//! Pure-Rust ELF64 little-endian inspector for OpenSSL/BoringSSL and Go TLS uprobes.
//!
//! Supports:
//! - `PT_LOAD` virtual-address-to-file-offset translation.
//! - `.symtab` and `.dynsym` symbol lookup.
//! - `.rodata` OpenSSL/BoringSSL and Go version string extraction.
//! - Stripped Go binary symbol recovery via `.gopclntab` (`0xfffffff1`, `0xfffffff0`, `0xfffffffa`).

use crate::offsets::{Arch, SslStructOffsets, resolve_openssl_offsets};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const EM_BPF: u16 = 247;
const BPF_LD_IMM64: u8 = 0x18;
const BPF_PSEUDO_MAP_FD: u8 = 1;

const GOPCLNTAB_MAGIC_116: u32 = 0xfffffffa;
const GOPCLNTAB_MAGIC_118: u32 = 0xfffffff0;
const GOPCLNTAB_MAGIC_120: u32 = 0xfffffff1;

const GO_WRITE_KEY_LOG_SYMBOL: &str = "crypto/tls.(*Config).writeKeyLog";

/// A single `PT_LOAD` segment from an ELF64 binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
}

/// Metadata for an ELF64 section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub sh_type: u32,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_entsize: u64,
}

/// Parsed BPF ELF64 object (`e_machine = EM_BPF (247)`) for map FD relocation and program loading.
#[derive(Debug, Clone)]
pub struct BpfElf64<'a> {
    pub data: &'a [u8],
    pub sections: Vec<SectionInfo>,
}

/// Parsed ELF64 little-endian view.
#[derive(Debug, Clone)]
pub struct Elf64View<'a> {
    pub data: &'a [u8],
    pub arch: Arch,
    pub load_segments: Vec<LoadSegment>,
    pub sections: Vec<SectionInfo>,
}

/// Result of inspecting an OpenSSL or BoringSSL ELF64 binary/shared library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSslElfProbe {
    pub arch: Arch,
    pub version_string: Option<String>,
    pub profile_name: &'static str,
    pub offsets: SslStructOffsets,
    pub ssl_log_secret_offset: Option<u64>,
    pub ssl_write_offset: Option<u64>,
    pub ssl_write_ex_offset: Option<u64>,
    pub ssl_read_offset: Option<u64>,
    pub ssl_read_ex_offset: Option<u64>,
    pub ssl_do_handshake_offset: Option<u64>,
}

impl OpenSslElfProbe {
    /// Returns the preferred single uprobe symbol name and file offset.
    pub fn preferred_hook(&self) -> Option<(&'static str, u64, bool)> {
        if let Some(off) = self.ssl_log_secret_offset {
            return Some(("ssl_log_secret", off, true));
        }
        if let Some(off) = self.ssl_write_offset {
            return Some(("SSL_write", off, false));
        }
        if let Some(off) = self.ssl_write_ex_offset {
            return Some(("SSL_write_ex", off, false));
        }
        if let Some(off) = self.ssl_do_handshake_offset {
            return Some(("SSL_do_handshake", off, false));
        }
        if let Some(off) = self.ssl_read_offset {
            return Some(("SSL_read", off, false));
        }
        if let Some(off) = self.ssl_read_ex_offset {
            return Some(("SSL_read_ex", off, false));
        }
        None
    }

    /// Returns all deduplicated hooks to attach for maximum TLS 1.2 / 1.3 coverage.
    ///
    /// When `ssl_log_secret` is present (unstripped / BoringSSL), attaches only that symbol.
    /// Otherwise attaches `SSL_do_handshake`, `SSL_write`, `SSL_write_ex`, `SSL_read`, and
    /// `SSL_read_ex` so clients and servers using either legacy or OpenSSL 3 `_ex` APIs are caught.
    pub fn all_hooks(&self) -> Vec<(&'static str, u64, bool)> {
        if let Some(off) = self.ssl_log_secret_offset {
            return vec![("ssl_log_secret", off, true)];
        }
        let candidates = [
            ("SSL_do_handshake", self.ssl_do_handshake_offset),
            ("SSL_write", self.ssl_write_offset),
            ("SSL_write_ex", self.ssl_write_ex_offset),
            ("SSL_read", self.ssl_read_offset),
            ("SSL_read_ex", self.ssl_read_ex_offset),
        ];
        let mut hooks = Vec::new();
        for (sym, maybe_off) in candidates {
            if let Some(off) = maybe_off
                && !hooks.iter().any(|&(_, prev_off, _)| prev_off == off)
            {
                hooks.push((sym, off, false));
            }
        }
        hooks
    }
}

/// Result of inspecting a Go ELF64 binary for `crypto/tls.(*Config).writeKeyLog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoTlsElfProbe {
    pub arch: Arch,
    pub go_version: Option<String>,
    pub symbol_name: &'static str,
    pub write_key_log_vaddr: u64,
    pub write_key_log_offset: u64,
    pub recovered_from_gopclntab: bool,
}

/// Parses an ELF64 little-endian binary header, `PT_LOAD` segments, and section headers.
pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64View<'_>, String> {
    if bytes.len() < 64 {
        return Err("ELF file too short".to_string());
    }
    if &bytes[0..4] != ELF_MAGIC {
        return Err("Invalid ELF magic".to_string());
    }
    if bytes[4] != ELFCLASS64 {
        return Err("Only ELF64 binaries are supported".to_string());
    }
    if bytes[5] != ELFDATA2LSB {
        return Err("Only little-endian ELF64 binaries are supported".to_string());
    }

    let e_machine = read_u16(bytes, 18)?;
    let arch = Arch::from_elf_machine(e_machine)
        .ok_or_else(|| format!("Unsupported ELF architecture (e_machine={e_machine})"))?;

    let e_phoff = read_u64(bytes, 32)? as usize;
    let e_shoff = read_u64(bytes, 40)? as usize;
    let e_phentsize = read_u16(bytes, 54)? as usize;
    let e_phnum = read_u16(bytes, 56)? as usize;
    let e_shentsize = read_u16(bytes, 58)? as usize;
    let e_shnum = read_u16(bytes, 60)? as usize;
    let e_shstrndx = read_u16(bytes, 62)? as usize;

    let mut load_segments = Vec::new();
    for i in 0..e_phnum {
        let base = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or("phdr overflow")?)
            .ok_or("phdr offset overflow")?;
        if base + 56 > bytes.len() {
            break;
        }
        let p_type = read_u32(bytes, base)?;
        if p_type == PT_LOAD {
            load_segments.push(LoadSegment {
                p_offset: read_u64(bytes, base + 8)?,
                p_vaddr: read_u64(bytes, base + 16)?,
                p_filesz: read_u64(bytes, base + 32)?,
            });
        }
    }

    let mut raw_sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff
            .checked_add(i.checked_mul(e_shentsize).ok_or("shdr overflow")?)
            .ok_or("shdr offset overflow")?;
        if base + 64 > bytes.len() {
            break;
        }
        raw_sections.push((
            read_u32(bytes, base)? as usize, // sh_name
            read_u32(bytes, base + 4)?,      // sh_type
            read_u64(bytes, base + 16)?,     // sh_addr
            read_u64(bytes, base + 24)?,     // sh_offset
            read_u64(bytes, base + 32)?,     // sh_size
            read_u32(bytes, base + 40)?,     // sh_link
            read_u32(bytes, base + 44)?,     // sh_info
            read_u64(bytes, base + 56)?,     // sh_entsize
        ));
    }

    let shstrtab = raw_sections
        .get(e_shstrndx)
        .and_then(|s| slice_range(bytes, s.3, s.4))
        .unwrap_or(&[]);

    let mut sections = Vec::with_capacity(raw_sections.len());
    for (sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize) in
        raw_sections
    {
        let name = read_c_str(shstrtab, sh_name).unwrap_or("").to_string();
        sections.push(SectionInfo {
            name,
            sh_type,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_entsize,
        });
    }

    Ok(Elf64View {
        data: bytes,
        arch,
        load_segments,
        sections,
    })
}

/// Parses an ELF64 little-endian BPF object (`e_machine = EM_BPF (247)`).
pub fn parse_bpf_elf64(bytes: &[u8]) -> Result<BpfElf64<'_>, String> {
    if bytes.len() < 64 {
        return Err("BPF ELF object too short".to_string());
    }
    if &bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err("Invalid ELF64 little-endian BPF object".to_string());
    }
    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_BPF {
        return Err(format!(
            "Expected EM_BPF (247) object, got e_machine={e_machine}"
        ));
    }

    let e_shoff = read_u64(bytes, 40)? as usize;
    let e_shentsize = read_u16(bytes, 58)? as usize;
    let e_shnum = read_u16(bytes, 60)? as usize;
    let e_shstrndx = read_u16(bytes, 62)? as usize;

    let mut raw_sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff
            .checked_add(i.checked_mul(e_shentsize).ok_or("shdr overflow")?)
            .ok_or("shdr offset overflow")?;
        if base + 64 > bytes.len() {
            break;
        }
        raw_sections.push((
            read_u32(bytes, base)? as usize,
            read_u32(bytes, base + 4)?,
            read_u64(bytes, base + 16)?,
            read_u64(bytes, base + 24)?,
            read_u64(bytes, base + 32)?,
            read_u32(bytes, base + 40)?,
            read_u32(bytes, base + 44)?,
            read_u64(bytes, base + 56)?,
        ));
    }

    let shstrtab = raw_sections
        .get(e_shstrndx)
        .and_then(|s| slice_range(bytes, s.3, s.4))
        .unwrap_or(&[]);

    let mut sections = Vec::with_capacity(raw_sections.len());
    for (sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize) in
        raw_sections
    {
        let name = read_c_str(shstrtab, sh_name).unwrap_or("").to_string();
        sections.push(SectionInfo {
            name,
            sh_type,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_entsize,
        });
    }

    Ok(BpfElf64 {
        data: bytes,
        sections,
    })
}

/// Extracts BPF program instructions for `section_name` and patches all ELF `.rel`/`.rela`
/// `LD_IMM64` map references (`BPF_PSEUDO_MAP_FD`) with the live kernel map FDs.
pub fn patch_bpf_map_relocations(
    bpf_elf: &BpfElf64<'_>,
    section_name: &str,
    map_fds: &[(&str, i32)],
) -> Result<Vec<u8>, String> {
    let (sec_idx, sec) = bpf_elf
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.name == section_name)
        .ok_or_else(|| format!("BPF program section '{section_name}' not found"))?;
    let raw_insns = slice_range(bpf_elf.data, sec.sh_offset, sec.sh_size)
        .ok_or_else(|| format!("BPF section '{section_name}' out of bounds"))?;
    if raw_insns.len() < 8 || raw_insns.len() % 8 != 0 {
        return Err(format!(
            "BPF section '{section_name}' has invalid length {}",
            raw_insns.len()
        ));
    }
    let mut insns = raw_insns.to_vec();

    let rel_name = format!(".rel{section_name}");
    let rela_name = format!(".rela{section_name}");

    for rel_sec in &bpf_elf.sections {
        if rel_sec.sh_type != SHT_REL && rel_sec.sh_type != SHT_RELA {
            continue;
        }
        let targets_section = rel_sec.sh_info as usize == sec_idx
            || rel_sec.name == rel_name
            || rel_sec.name == rela_name;
        if !targets_section {
            continue;
        }

        let entry_size = if rel_sec.sh_entsize != 0 {
            rel_sec.sh_entsize as usize
        } else if rel_sec.sh_type == SHT_RELA {
            24
        } else {
            16
        };
        if entry_size < 16 {
            continue;
        }
        let Some(rel_bytes) = slice_range(bpf_elf.data, rel_sec.sh_offset, rel_sec.sh_size) else {
            continue;
        };
        let Some(sym_sec) = bpf_elf.sections.get(rel_sec.sh_link as usize) else {
            continue;
        };
        let sym_entsize = if sym_sec.sh_entsize == 0 {
            24
        } else {
            sym_sec.sh_entsize as usize
        };
        let Some(sym_bytes) = slice_range(bpf_elf.data, sym_sec.sh_offset, sym_sec.sh_size) else {
            continue;
        };
        let Some(str_sec) = bpf_elf.sections.get(sym_sec.sh_link as usize) else {
            continue;
        };
        let Some(str_bytes) = slice_range(bpf_elf.data, str_sec.sh_offset, str_sec.sh_size) else {
            continue;
        };

        let mut off = 0usize;
        while off + entry_size <= rel_bytes.len() {
            let r_offset = read_u64(rel_bytes, off)? as usize;
            let r_info = read_u64(rel_bytes, off + 8)?;
            let r_addend = if rel_sec.sh_type == SHT_RELA && entry_size >= 24 {
                read_u64(rel_bytes, off + 16)? as i64
            } else {
                0
            };
            let sym_idx = (r_info >> 32) as usize;

            let sym_off = sym_idx.saturating_mul(sym_entsize);
            if sym_off + 24 <= sym_bytes.len() {
                let st_name = read_u32(sym_bytes, sym_off)? as usize;
                let st_info = sym_bytes[sym_off + 4];
                let st_shndx = read_u16(sym_bytes, sym_off + 6)?;
                let mut sym_name = read_c_str(str_bytes, st_name).unwrap_or("");

                // Support STT_SECTION (3) relocations into `.maps` where the map offset
                // is encoded in the instruction immediate or RELA addend.
                if sym_name.is_empty() && (st_info & 0x0f) == 3 && r_offset + 8 <= insns.len() {
                    let insn_imm = read_u32(&insns, r_offset + 4)? as i64;
                    let target_off = if rel_sec.sh_type == SHT_RELA && r_addend != 0 {
                        r_addend as u64
                    } else {
                        insn_imm as u64
                    };
                    let mut scan = 0usize;
                    while scan + 24 <= sym_bytes.len() {
                        let cand_shndx = read_u16(sym_bytes, scan + 6)?;
                        let cand_val = read_u64(sym_bytes, scan + 8)?;
                        let cand_name_off = read_u32(sym_bytes, scan)? as usize;
                        if cand_shndx == st_shndx && cand_val == target_off {
                            let cand_name = read_c_str(str_bytes, cand_name_off).unwrap_or("");
                            if !cand_name.is_empty() {
                                sym_name = cand_name;
                                break;
                            }
                        }
                        scan += sym_entsize;
                    }
                }

                if let Some(&(_, fd)) = map_fds.iter().find(|(name, _)| *name == sym_name) {
                    if r_offset + 16 > insns.len() {
                        return Err(format!(
                            "BPF relocation offset {r_offset} exceeds section '{section_name}'"
                        ));
                    }
                    if insns[r_offset] != BPF_LD_IMM64 {
                        return Err(format!(
                            "Unexpected BPF opcode 0x{:02x} at relocation offset {r_offset} for map '{sym_name}'",
                            insns[r_offset]
                        ));
                    }
                    insns[r_offset + 1] = (insns[r_offset + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
                    insns[r_offset + 4..r_offset + 8].copy_from_slice(&fd.to_le_bytes());
                    insns[r_offset + 12..r_offset + 16].copy_from_slice(&0u32.to_le_bytes());
                } else if !sym_name.is_empty() {
                    return Err(format!(
                        "Unresolved BPF relocation symbol '{sym_name}' in section '{section_name}'"
                    ));
                }
            }
            off += entry_size;
        }
    }

    Ok(insns)
}

impl<'a> Elf64View<'a> {
    /// Converts a virtual address to an ELF file offset using `PT_LOAD` segments.
    pub fn vaddr_to_file_offset(&self, vaddr: u64) -> Option<u64> {
        for seg in &self.load_segments {
            if vaddr >= seg.p_vaddr && vaddr < seg.p_vaddr.saturating_add(seg.p_filesz) {
                return Some(seg.p_offset.saturating_add(vaddr - seg.p_vaddr));
            }
        }
        None
    }

    /// Returns the raw bytes of the first section matching `name`.
    pub fn section_bytes(&self, name: &str) -> Option<&'a [u8]> {
        let sec = self.sections.iter().find(|s| s.name == name)?;
        slice_range(self.data, sec.sh_offset, sec.sh_size)
    }

    /// Searches `.symtab` and `.dynsym` for a symbol name and returns its virtual address.
    pub fn find_symbol_vaddr(&self, target: &str) -> Option<u64> {
        for sec in &self.sections {
            if sec.sh_type != SHT_SYMTAB && sec.sh_type != SHT_DYNSYM {
                continue;
            }
            let entsize = if sec.sh_entsize == 0 {
                24
            } else {
                sec.sh_entsize as usize
            };
            if entsize < 24 {
                continue;
            }
            let Some(sym_bytes) = slice_range(self.data, sec.sh_offset, sec.sh_size) else {
                continue;
            };
            let Some(str_sec) = self.sections.get(sec.sh_link as usize) else {
                continue;
            };
            let Some(str_bytes) = slice_range(self.data, str_sec.sh_offset, str_sec.sh_size) else {
                continue;
            };

            let mut off = 0usize;
            while off + 24 <= sym_bytes.len() {
                let st_name = u32::from_le_bytes([
                    sym_bytes[off],
                    sym_bytes[off + 1],
                    sym_bytes[off + 2],
                    sym_bytes[off + 3],
                ]) as usize;
                let st_value = u64::from_le_bytes([
                    sym_bytes[off + 8],
                    sym_bytes[off + 9],
                    sym_bytes[off + 10],
                    sym_bytes[off + 11],
                    sym_bytes[off + 12],
                    sym_bytes[off + 13],
                    sym_bytes[off + 14],
                    sym_bytes[off + 15],
                ]);
                if st_value != 0 {
                    if let Some(name) = read_c_str(str_bytes, st_name) {
                        if name == target {
                            return Some(st_value);
                        }
                    }
                }
                off += entsize;
            }
        }
        None
    }

    /// Searches symbol tables and translates the matching symbol virtual address to a file offset.
    pub fn find_symbol_file_offset(&self, target: &str) -> Option<u64> {
        let vaddr = self.find_symbol_vaddr(target)?;
        self.vaddr_to_file_offset(vaddr)
    }

    /// Resolves a Go function virtual address from `.gopclntab`.
    pub fn find_go_func_vaddr_in_gopclntab(&self, target: &str) -> Option<u64> {
        let pcln = self.section_bytes(".gopclntab")?;
        if pcln.len() < 64 {
            return None;
        }
        let magic = read_u32(pcln, 0).ok()?;
        let ptr_size = pcln[7] as usize;
        if ptr_size != 8 && ptr_size != 4 {
            return None;
        }

        match magic {
            GOPCLNTAB_MAGIC_120 | GOPCLNTAB_MAGIC_118 => {
                if pcln.len() < 72 {
                    return None;
                }
                let nfunc = read_u64(pcln, 8).ok()? as usize;
                let text_start = read_u64(pcln, 24).ok()?;
                let funcname_off = read_u64(pcln, 32).ok()? as usize;
                let pcln_off = read_u64(pcln, 64).ok()? as usize;

                if funcname_off >= pcln.len() || pcln_off >= pcln.len() {
                    return None;
                }
                let funcname_tab = &pcln[funcname_off..];
                let ftab = &pcln[pcln_off..];

                for i in 0..nfunc {
                    let entry_pos = i.checked_mul(8)?;
                    if entry_pos + 8 > ftab.len() {
                        break;
                    }
                    let entry_off = read_u32(ftab, entry_pos).ok()? as u64;
                    let func_off = read_u32(ftab, entry_pos + 4).ok()? as usize;
                    if func_off + 8 > ftab.len() {
                        continue;
                    }
                    let name_off = i32::from_le_bytes([
                        ftab[func_off + 4],
                        ftab[func_off + 5],
                        ftab[func_off + 6],
                        ftab[func_off + 7],
                    ]);
                    if name_off < 0 {
                        continue;
                    }
                    if let Some(name) = read_c_str(funcname_tab, name_off as usize) {
                        if name == target {
                            return Some(text_start.wrapping_add(entry_off));
                        }
                    }
                }
                None
            }
            GOPCLNTAB_MAGIC_116 => {
                let nfunc = read_u64(pcln, 8).ok()? as usize;
                let funcname_off = read_u64(pcln, 24).ok()? as usize;
                let pcln_off = read_u64(pcln, 56).ok()? as usize;

                if funcname_off >= pcln.len() || pcln_off >= pcln.len() {
                    return None;
                }
                let funcname_tab = &pcln[funcname_off..];
                let ftab = &pcln[pcln_off..];
                let entry_size = ptr_size * 2;

                for i in 0..nfunc {
                    let entry_pos = i.checked_mul(entry_size)?;
                    if entry_pos + entry_size > ftab.len() {
                        break;
                    }
                    let entry_pc = if ptr_size == 8 {
                        read_u64(ftab, entry_pos).ok()?
                    } else {
                        read_u32(ftab, entry_pos).ok()? as u64
                    };
                    let func_off = if ptr_size == 8 {
                        read_u64(ftab, entry_pos + 8).ok()? as usize
                    } else {
                        read_u32(ftab, entry_pos + 4).ok()? as usize
                    };
                    if func_off + ptr_size + 4 > ftab.len() {
                        continue;
                    }
                    let name_off = i32::from_le_bytes([
                        ftab[func_off + ptr_size],
                        ftab[func_off + ptr_size + 1],
                        ftab[func_off + ptr_size + 2],
                        ftab[func_off + ptr_size + 3],
                    ]);
                    if name_off < 0 {
                        continue;
                    }
                    if let Some(name) = read_c_str(funcname_tab, name_off as usize) {
                        if name == target {
                            return Some(entry_pc);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// Extracts an OpenSSL / BoringSSL version string from an ELF64 binary (e.g., `libssl.so` or
/// sibling `libcrypto.so`), checking `.rodata` first and `.dynstr` symbol-version tags as fallback.
pub fn extract_openssl_version_from_elf(bytes: &[u8]) -> Option<String> {
    let elf = parse_elf64(bytes).ok()?;
    let rodata = elf.section_bytes(".rodata").unwrap_or(&[]);
    if let Some(v) = extract_openssl_version(rodata) {
        return Some(v);
    }
    let dynstr = elf.section_bytes(".dynstr").unwrap_or(&[]);
    extract_openssl_symver_tag(dynstr)
}

/// Inspects an OpenSSL or BoringSSL ELF64 library/executable for uprobe hook offsets.
pub fn inspect_openssl_elf(bytes: &[u8]) -> Result<OpenSslElfProbe, String> {
    inspect_openssl_elf_with_version_hint(bytes, None)
}

/// Inspects an OpenSSL or BoringSSL ELF64 library/executable, optionally using a version string
/// obtained from a sibling `libcrypto.so` when `libssl.so` itself omits `OPENSSL_VERSION_TEXT`.
pub fn inspect_openssl_elf_with_version_hint(
    bytes: &[u8],
    version_hint: Option<&str>,
) -> Result<OpenSslElfProbe, String> {
    let elf = parse_elf64(bytes)?;
    let rodata = elf.section_bytes(".rodata").unwrap_or(&[]);
    let dynstr = elf.section_bytes(".dynstr").unwrap_or(&[]);
    let version_string = extract_openssl_version(rodata)
        .or_else(|| {
            version_hint
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| extract_openssl_symver_tag(dynstr));

    let (profile_name, offsets) = version_string
        .as_deref()
        .and_then(|v| resolve_openssl_offsets(v, elf.arch))
        .unwrap_or_else(|| {
            resolve_openssl_offsets("OpenSSL 3.0.12", elf.arch).expect("fallback profile")
        });

    let ssl_log_secret_offset = elf.find_symbol_file_offset("ssl_log_secret");
    let ssl_write_offset = elf.find_symbol_file_offset("SSL_write");
    let ssl_write_ex_offset = elf.find_symbol_file_offset("SSL_write_ex");
    let ssl_read_offset = elf.find_symbol_file_offset("SSL_read");
    let ssl_read_ex_offset = elf.find_symbol_file_offset("SSL_read_ex");
    let ssl_do_handshake_offset = elf.find_symbol_file_offset("SSL_do_handshake");

    if ssl_log_secret_offset.is_none()
        && ssl_write_offset.is_none()
        && ssl_write_ex_offset.is_none()
        && ssl_read_offset.is_none()
        && ssl_read_ex_offset.is_none()
        && ssl_do_handshake_offset.is_none()
    {
        return Err("No OpenSSL/BoringSSL TLS symbols found in ELF binary".to_string());
    }

    Ok(OpenSslElfProbe {
        arch: elf.arch,
        version_string,
        profile_name,
        offsets,
        ssl_log_secret_offset,
        ssl_write_offset,
        ssl_write_ex_offset,
        ssl_read_offset,
        ssl_read_ex_offset,
        ssl_do_handshake_offset,
    })
}

/// Inspects a Go ELF64 binary for `crypto/tls.(*Config).writeKeyLog` via `.symtab` or `.gopclntab`.
pub fn inspect_go_elf(bytes: &[u8]) -> Result<GoTlsElfProbe, String> {
    let elf = parse_elf64(bytes)?;
    let rodata = elf.section_bytes(".rodata").unwrap_or(&[]);
    let go_version = extract_go_version(rodata);

    if let Some(vaddr) = elf.find_symbol_vaddr(GO_WRITE_KEY_LOG_SYMBOL) {
        let offset = elf
            .vaddr_to_file_offset(vaddr)
            .ok_or_else(|| format!("Symbol vaddr 0x{vaddr:x} not mapped in PT_LOAD"))?;
        return Ok(GoTlsElfProbe {
            arch: elf.arch,
            go_version,
            symbol_name: GO_WRITE_KEY_LOG_SYMBOL,
            write_key_log_vaddr: vaddr,
            write_key_log_offset: offset,
            recovered_from_gopclntab: false,
        });
    }

    if let Some(vaddr) = elf.find_go_func_vaddr_in_gopclntab(GO_WRITE_KEY_LOG_SYMBOL) {
        let offset = elf
            .vaddr_to_file_offset(vaddr)
            .ok_or_else(|| format!(".gopclntab vaddr 0x{vaddr:x} not mapped in PT_LOAD"))?;
        return Ok(GoTlsElfProbe {
            arch: elf.arch,
            go_version,
            symbol_name: GO_WRITE_KEY_LOG_SYMBOL,
            write_key_log_vaddr: vaddr,
            write_key_log_offset: offset,
            recovered_from_gopclntab: true,
        });
    }

    Err(format!(
        "Symbol `{GO_WRITE_KEY_LOG_SYMBOL}` not found in .symtab or .gopclntab"
    ))
}

fn extract_openssl_version(rodata: &[u8]) -> Option<String> {
    if find_bytes(rodata, b"BoringSSL").is_some() {
        return Some("BoringSSL".to_string());
    }
    let needle = b"OpenSSL ";
    let mut start = 0usize;
    while let Some(rel) = find_bytes(&rodata[start..], needle) {
        let idx = start + rel;
        let rest = &rodata[idx..];
        let end = rest
            .iter()
            .position(|&b| b == 0 || b == b'\n' || b == b'\r')
            .unwrap_or_else(|| rest.len().min(64));
        if end > needle.len() + 2 {
            let candidate = &rest[..end.min(64)];
            if candidate
                .get(needle.len())
                .is_some_and(|b| b.is_ascii_digit())
            {
                if let Ok(s) = std::str::from_utf8(candidate) {
                    return Some(s.trim().to_string());
                }
            }
        }
        start = idx + needle.len();
    }
    None
}

fn extract_openssl_symver_tag(dynstr: &[u8]) -> Option<String> {
    // ELF `.dynstr` in stripped `libssl.so.3` / `libssl.so.1.1` carries symbol-version tags
    // such as `OPENSSL_3.0.0`, `OPENSSL_3.2.0`, `OPENSSL_3.4.0`, `OPENSSL_1_1_1`.
    // Pick the highest version tag present.
    let needle = b"OPENSSL_";
    let mut best: Option<(u32, u32, u32)> = None;
    let mut start = 0usize;
    while let Some(rel) = find_bytes(&dynstr[start..], needle) {
        let idx = start + rel + needle.len();
        let rest = &dynstr[idx..];
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .unwrap_or_else(|| rest.len().min(24));
        if let Ok(tag) = std::str::from_utf8(&rest[..end.min(24)]) {
            let nums: Vec<u32> = tag
                .split(['.', '_'])
                .take(3)
                .filter_map(|p| {
                    let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse::<u32>().ok()
                })
                .collect();
            if nums.len() >= 2 {
                let ver = (nums[0], nums[1], nums.get(2).copied().unwrap_or(0));
                if best.is_none_or(|b| ver > b) {
                    best = Some(ver);
                }
            }
        }
        start = idx;
    }
    best.map(|(maj, min, patch)| format!("OpenSSL {maj}.{min}.{patch}"))
}

fn extract_go_version(rodata: &[u8]) -> Option<String> {
    let needle = b"go1.";
    let mut start = 0usize;
    while let Some(rel) = find_bytes(&rodata[start..], needle) {
        let idx = start + rel;
        let rest = &rodata[idx..];
        let mut end = needle.len();
        while end < rest.len() && end < 20 && (rest[end].is_ascii_digit() || rest[end] == b'.') {
            end += 1;
        }
        if end > needle.len() && rest.get(needle.len()).is_some_and(|b| b.is_ascii_digit()) {
            if let Ok(s) = std::str::from_utf8(&rest[..end]) {
                return Some(s.to_string());
            }
        }
        start = idx + needle.len();
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_c_str(table: &[u8], offset: usize) -> Option<&str> {
    if offset >= table.len() {
        return None;
    }
    let slice = &table[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).ok()
}

fn slice_range(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let s = bytes.get(off..off + 2).ok_or("EOF reading u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let s = bytes.get(off..off + 4).ok_or("EOF reading u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, String> {
    let s = bytes.get(off..off + 8).ok_or("EOF reading u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSection<'a> {
        name: &'a str,
        sh_type: u32,
        sh_addr: u64,
        data: Vec<u8>,
        sh_link: u32,
        sh_entsize: u64,
    }

    fn build_synthetic_elf64(
        e_machine: u16,
        load_vaddr: u64,
        load_offset: u64,
        load_filesz: u64,
        sections: Vec<TestSection<'_>>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 64]; // ELF header placeholder
        let phoff = buf.len() as u64;
        // Single PT_LOAD program header (56 bytes)
        let mut phdr = [0u8; 56];
        phdr[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        phdr[8..16].copy_from_slice(&load_offset.to_le_bytes());
        phdr[16..24].copy_from_slice(&load_vaddr.to_le_bytes());
        phdr[32..40].copy_from_slice(&load_filesz.to_le_bytes());
        buf.extend_from_slice(&phdr);

        // Null section + user sections + .shstrtab
        let mut shstrtab = vec![0u8];
        let mut entries: Vec<(u32, u32, u64, u64, u64, u32, u64)> = vec![(0, 0, 0, 0, 0, 0, 0)];

        for sec in sections {
            let name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(sec.name.as_bytes());
            shstrtab.push(0);

            let offset = buf.len() as u64;
            let size = sec.data.len() as u64;
            buf.extend_from_slice(&sec.data);
            entries.push((
                name_off,
                sec.sh_type,
                sec.sh_addr,
                offset,
                size,
                sec.sh_link,
                sec.sh_entsize,
            ));
        }

        let shstr_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let shstr_off = buf.len() as u64;
        let shstr_size = shstrtab.len() as u64;
        buf.extend_from_slice(&shstrtab);
        let shstrndx = entries.len() as u16;
        entries.push((shstr_name_off, 3, 0, shstr_off, shstr_size, 0, 0));

        let shoff = buf.len() as u64;
        for (sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize) in &entries {
            let mut shdr = [0u8; 64];
            shdr[0..4].copy_from_slice(&sh_name.to_le_bytes());
            shdr[4..8].copy_from_slice(&sh_type.to_le_bytes());
            shdr[16..24].copy_from_slice(&sh_addr.to_le_bytes());
            shdr[24..32].copy_from_slice(&sh_offset.to_le_bytes());
            shdr[32..40].copy_from_slice(&sh_size.to_le_bytes());
            shdr[40..44].copy_from_slice(&sh_link.to_le_bytes());
            shdr[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
            buf.extend_from_slice(&shdr);
        }

        // Fill ELF64 header
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());
        buf
    }

    fn make_sym64(name_off: u32, st_value: u64) -> [u8; 24] {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_off.to_le_bytes());
        sym[8..16].copy_from_slice(&st_value.to_le_bytes());
        sym
    }

    #[test]
    fn inspects_openssl_elf_version_and_symbols() {
        let mut dynstr = vec![0u8];
        let ssl_write_name = dynstr.len() as u32;
        dynstr.extend_from_slice(b"SSL_write\0");
        let log_secret_name = dynstr.len() as u32;
        dynstr.extend_from_slice(b"ssl_log_secret\0");

        let mut dynsym = Vec::new();
        dynsym.extend_from_slice(&make_sym64(0, 0));
        dynsym.extend_from_slice(&make_sym64(ssl_write_name, 0x401234));
        dynsym.extend_from_slice(&make_sym64(log_secret_name, 0x402000));

        let rodata = b"\x00OpenSSL 3.0.13 30 Jan 2024\x00".to_vec();

        // Section indices: 0=null, 1=.dynstr, 2=.dynsym, 3=.rodata
        let elf = build_synthetic_elf64(
            Arch::X86_64.elf_machine(),
            0x400000,
            0x1000,
            0x10000,
            vec![
                TestSection {
                    name: ".dynstr",
                    sh_type: 3,
                    sh_addr: 0,
                    data: dynstr,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                TestSection {
                    name: ".dynsym",
                    sh_type: SHT_DYNSYM,
                    sh_addr: 0,
                    data: dynsym,
                    sh_link: 1,
                    sh_entsize: 24,
                },
                TestSection {
                    name: ".rodata",
                    sh_type: 1,
                    sh_addr: 0,
                    data: rodata,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
        );

        let probe = inspect_openssl_elf(&elf).expect("valid OpenSSL ELF");
        assert_eq!(probe.arch, Arch::X86_64);
        assert_eq!(probe.profile_name, "OpenSSL 3.0.12+");
        assert_eq!(
            probe.version_string.as_deref(),
            Some("OpenSSL 3.0.13 30 Jan 2024")
        );
        assert_eq!(probe.ssl_write_offset, Some(0x2234));
        assert_eq!(probe.ssl_log_secret_offset, Some(0x3000));
        assert_eq!(
            probe.preferred_hook(),
            Some(("ssl_log_secret", 0x3000, true))
        );
        assert_eq!(probe.all_hooks(), vec![("ssl_log_secret", 0x3000, true)]);

        let hinted = inspect_openssl_elf_with_version_hint(&elf, Some("OpenSSL 3.2.6")).unwrap();
        assert_eq!(hinted.profile_name, "OpenSSL 3.0.12+");
    }

    #[test]
    fn inspects_stripped_go_elf_via_gopclntab_120() {
        let funcname = b"\x00crypto/tls.(*Config).writeKeyLog\x00".to_vec();
        // ftab: 1 entry (8 bytes) + _func struct at offset 8 (entryOff=0x440, nameOff=1)
        let mut ftab = Vec::new();
        ftab.extend_from_slice(&0x440u32.to_le_bytes()); // entryOff
        ftab.extend_from_slice(&8u32.to_le_bytes()); // funcOff
        ftab.extend_from_slice(&0x440u32.to_le_bytes()); // _func.entryOff
        ftab.extend_from_slice(&1i32.to_le_bytes()); // _func.nameOff

        let mut pcln = vec![0u8; 72];
        let funcname_off = 72u64;
        let pcln_off = funcname_off + funcname.len() as u64;
        pcln[0..4].copy_from_slice(&GOPCLNTAB_MAGIC_120.to_le_bytes());
        pcln[6] = 1; // minLC
        pcln[7] = 8; // ptrSize
        pcln[8..16].copy_from_slice(&1u64.to_le_bytes()); // nfunc
        pcln[24..32].copy_from_slice(&0x500000u64.to_le_bytes()); // textStart
        pcln[32..40].copy_from_slice(&funcname_off.to_le_bytes());
        pcln[64..72].copy_from_slice(&pcln_off.to_le_bytes());
        pcln.extend_from_slice(&funcname);
        pcln.extend_from_slice(&ftab);

        let rodata = b"\x00go1.22.4\x00".to_vec();

        let elf = build_synthetic_elf64(
            Arch::Aarch64.elf_machine(),
            0x500000,
            0x2000,
            0x20000,
            vec![
                TestSection {
                    name: ".gopclntab",
                    sh_type: 1,
                    sh_addr: 0,
                    data: pcln,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                TestSection {
                    name: ".rodata",
                    sh_type: 1,
                    sh_addr: 0,
                    data: rodata,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
        );

        let probe = inspect_go_elf(&elf).expect("valid stripped Go ELF");
        assert_eq!(probe.arch, Arch::Aarch64);
        assert_eq!(probe.go_version.as_deref(), Some("go1.22.4"));
        assert!(probe.recovered_from_gopclntab);
        assert_eq!(probe.write_key_log_vaddr, 0x500440);
        assert_eq!(probe.write_key_log_offset, 0x2440);
    }

    #[test]
    fn patches_bpf_elf_map_fd_relocations() {
        let mut strtab = vec![0u8];
        let keylog_name = strtab.len() as u32;
        strtab.extend_from_slice(b"keylog_events\0");
        let cfg_name = strtab.len() as u32;
        strtab.extend_from_slice(b"probe_config\0");
        let seen_name = strtab.len() as u32;
        strtab.extend_from_slice(b"seen_secrets\0");

        let mut symtab = Vec::new();
        symtab.extend_from_slice(&make_sym64(0, 0)); // idx 0: null
        symtab.extend_from_slice(&make_sym64(keylog_name, 0)); // idx 1
        symtab.extend_from_slice(&make_sym64(cfg_name, 32)); // idx 2
        symtab.extend_from_slice(&make_sym64(seen_name, 64)); // idx 3

        // 3 LD_IMM64 instructions (16 bytes each) + BPF_EXIT (8 bytes) = 56 bytes
        let mut prog = vec![0u8; 56];
        // offset 0: r1 = map(keylog_events)
        prog[0] = BPF_LD_IMM64;
        prog[1] = 1; // dst_reg = r1, src_reg = 0
        // offset 16: r2 = map(probe_config)
        prog[16] = BPF_LD_IMM64;
        prog[17] = 2; // dst_reg = r2
        // offset 32: r3 = map(seen_secrets)
        prog[32] = BPF_LD_IMM64;
        prog[33] = 3; // dst_reg = r3
        // offset 48: BPF_EXIT
        prog[48] = 0x95;

        let mut rel = Vec::new();
        for (off, sym_idx) in [(0u64, 1u64), (16u64, 2u64), (32u64, 3u64)] {
            rel.extend_from_slice(&off.to_le_bytes());
            rel.extend_from_slice(&((sym_idx << 32) | 1).to_le_bytes());
        }

        // Section indices: 0=null, 1=.strtab, 2=.symtab, 3=uprobe/ssl_log_secret, 4=.rel.uprobe/ssl_log_secret
        let bpf_bytes = build_synthetic_elf64(
            EM_BPF,
            0,
            0,
            0,
            vec![
                TestSection {
                    name: ".strtab",
                    sh_type: 3,
                    sh_addr: 0,
                    data: strtab,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                TestSection {
                    name: ".symtab",
                    sh_type: SHT_SYMTAB,
                    sh_addr: 0,
                    data: symtab,
                    sh_link: 1,
                    sh_entsize: 24,
                },
                TestSection {
                    name: "uprobe/ssl_log_secret",
                    sh_type: 1,
                    sh_addr: 0,
                    data: prog,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                TestSection {
                    name: ".reluprobe/ssl_log_secret",
                    sh_type: SHT_REL,
                    sh_addr: 0,
                    data: rel,
                    sh_link: 2,
                    sh_entsize: 16,
                },
            ],
        );

        let bpf_elf = parse_bpf_elf64(&bpf_bytes).expect("valid EM_BPF object");
        let patched = patch_bpf_map_relocations(
            &bpf_elf,
            "uprobe/ssl_log_secret",
            &[
                ("keylog_events", 11),
                ("probe_config", 12),
                ("seen_secrets", 13),
            ],
        )
        .expect("map FD relocations patched");

        assert_eq!(patched[1], 1 | (BPF_PSEUDO_MAP_FD << 4));
        assert_eq!(i32::from_le_bytes(patched[4..8].try_into().unwrap()), 11);
        assert_eq!(patched[17], 2 | (BPF_PSEUDO_MAP_FD << 4));
        assert_eq!(i32::from_le_bytes(patched[20..24].try_into().unwrap()), 12);
        assert_eq!(patched[33], 3 | (BPF_PSEUDO_MAP_FD << 4));
        assert_eq!(i32::from_le_bytes(patched[36..40].try_into().unwrap()), 13);

        // Missing map FD must error loudly rather than loading an unpatched map pointer.
        let err =
            patch_bpf_map_relocations(&bpf_elf, "uprobe/ssl_log_secret", &[("keylog_events", 11)])
                .expect_err("missing map FD should fail");
        assert!(err.contains("probe_config"));
    }
}
