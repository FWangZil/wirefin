//! Distributed trace context models shared across packet dissectors, flow storage, and UI.

use std::fmt;

/// Standard distributed tracing or correlation identifier format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceFormat {
    W3c,
    B3,
    SkyWalkingSw8,
    Jaeger,
    AwsXray,
    SqlCommenter,
    RequestId,
    SipCallId,
    InferredCausal,
}

impl TraceFormat {
    /// Short lowercase machine code suitable for filters, JSON, and CLI output.
    pub fn code(self) -> &'static str {
        match self {
            Self::W3c => "w3c",
            Self::B3 => "b3",
            Self::SkyWalkingSw8 => "sw8",
            Self::Jaeger => "jaeger",
            Self::AwsXray => "xray",
            Self::SqlCommenter => "sqlcommenter",
            Self::RequestId => "request-id",
            Self::SipCallId => "sip",
            Self::InferredCausal => "inferred",
        }
    }

    /// Compact human-readable badge label.
    pub fn label(self) -> &'static str {
        match self {
            Self::W3c => "W3C",
            Self::B3 => "B3",
            Self::SkyWalkingSw8 => "SW8",
            Self::Jaeger => "Jaeger",
            Self::AwsXray => "X-Ray",
            Self::SqlCommenter => "SQL",
            Self::RequestId => "ReqID",
            Self::SipCallId => "SIP",
            Self::InferredCausal => "Auto",
        }
    }
}

impl fmt::Display for TraceFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Extracted distributed trace context attached to a packet, L7 transaction, or flow chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub sampled: Option<bool>,
    pub format: TraceFormat,
    pub trace_state: Option<String>,
    pub parent_service: Option<String>,
    pub parent_endpoint: Option<String>,
    pub source_header: String,
    pub raw_value: String,
}

impl TraceContext {
    /// Returns the first 12 characters of `trace_id` when longer, otherwise the full string.
    pub fn short_id(&self) -> String {
        if self.trace_id.chars().count() > 12 {
            self.trace_id.chars().take(12).collect()
        } else {
            self.trace_id.clone()
        }
    }

    /// Case-insensitive substring match against trace identifiers, endpoints, and format labels.
    pub fn matches_query(&self, query_lower: &str) -> bool {
        if query_lower.is_empty() {
            return false;
        }
        let contains_ci = |s: &str| s.to_ascii_lowercase().contains(query_lower);
        contains_ci(&self.trace_id)
            || self.span_id.as_deref().is_some_and(contains_ci)
            || self.parent_span_id.as_deref().is_some_and(contains_ci)
            || self.parent_service.as_deref().is_some_and(contains_ci)
            || self.parent_endpoint.as_deref().is_some_and(contains_ci)
            || contains_ci(&self.source_header)
            || contains_ci(self.format.code())
            || contains_ci(self.format.label())
            || contains_ci(&self.raw_value)
    }
}
