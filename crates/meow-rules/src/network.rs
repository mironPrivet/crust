use meow_common::{Metadata, Network as NetType, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;

pub struct NetworkRule {
    network: NetType,
    /// Go prints `NetWork.String()` (`tcp`/`udp`), whatever case the config used.
    raw: SmolStr,
    adapter: Adapter,
}

impl NetworkRule {
    pub fn new(network: &str, adapter: &str) -> Result<Self, String> {
        let (net, raw) = match network.to_uppercase().as_str() {
            "TCP" => (NetType::Tcp, "tcp"),
            "UDP" => (NetType::Udp, "udp"),
            _ => return Err(format!("unknown network: {network}")),
        };
        Ok(Self {
            network: net,
            raw: raw.into(),
            adapter: intern_adapter(adapter),
        })
    }
}

impl Rule for NetworkRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Network
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        metadata.network == self.network
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}
