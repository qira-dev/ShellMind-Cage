use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct PhantomBinding {
    pub env_var: String,
    pub secret_name: String,
    pub phantom_token: String,
    real_secret: String,
    pub allow_host: String,
    pub path_prefix: String,
    pub methods: Vec<String>,
}

impl Drop for PhantomBinding {
    fn drop(&mut self) {
        self.real_secret.zeroize();
    }
}

impl PhantomBinding {
    #[must_use]
    pub fn matches_target(&self, host: &str, path: &str, method: &str) -> bool {
        let host_ok = host.trim().eq_ignore_ascii_case(self.allow_host.trim());
        let path_ok = self.path_prefix.is_empty() || path.starts_with(&self.path_prefix);
        let method_ok = self.methods.is_empty()
            || self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method.trim()));
        host_ok && path_ok && method_ok
    }

    #[must_use]
    pub fn real_secret(&self) -> &str {
        &self.real_secret
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SwapOutcome {
    Replaced {
        text: String,
        swapped_count: usize,
    },
    BlockedExfiltration {
        secret_name: String,
        attempted_host: String,
        attempted_path: String,
    },
}

#[derive(Debug, Default, Clone)]
pub struct PhantomRegistry {
    bindings: Arc<RwLock<Vec<PhantomBinding>>>,
}

impl PhantomRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        env_var: impl Into<String>,
        secret_name: impl Into<String>,
        real_secret: impl Into<String>,
        allow_host: impl Into<String>,
        path_prefix: impl Into<String>,
        methods: Vec<String>,
    ) -> String {
        self.register_with_prefix(
            env_var,
            secret_name,
            real_secret,
            allow_host,
            path_prefix,
            methods,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_with_prefix(
        &self,
        env_var: impl Into<String>,
        secret_name: impl Into<String>,
        real_secret: impl Into<String>,
        allow_host: impl Into<String>,
        path_prefix: impl Into<String>,
        methods: Vec<String>,
        phantom_prefix: Option<&str>,
    ) -> String {
        let token = mint_phantom_token(phantom_prefix);
        let binding = PhantomBinding {
            env_var: env_var.into(),
            secret_name: secret_name.into(),
            phantom_token: token.clone(),
            real_secret: real_secret.into(),
            allow_host: allow_host.into(),
            path_prefix: path_prefix.into(),
            methods,
        };
        if let Ok(mut guard) = self.bindings.write() {
            guard.push(binding);
        }
        token
    }

    #[must_use]
    pub fn has_binding_for_target(&self, host: &str, path: &str, method: &str) -> bool {
        let Ok(guard) = self.bindings.read() else {
            return false;
        };
        guard.iter().any(|b| b.matches_target(host, path, method))
    }

    #[must_use]
    pub fn max_secret_len(&self) -> usize {
        let Ok(guard) = self.bindings.read() else {
            return 0;
        };
        guard.iter().map(|b| b.real_secret.len()).max().unwrap_or(0)
    }

    #[must_use]
    pub fn child_env_map(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        if let Ok(guard) = self.bindings.read() {
            for b in guard.iter() {
                env.insert(b.env_var.clone(), b.phantom_token.clone());
            }
        }
        env
    }

    #[must_use]
    pub fn all_real_secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(guard) = self.bindings.read() {
            for b in guard.iter() {
                out.push(b.real_secret.clone());
            }
        }
        out
    }

    #[must_use]
    pub fn swap_for_request(
        &self,
        host: &str,
        path: &str,
        method: &str,
        input: &str,
    ) -> SwapOutcome {
        let Ok(guard) = self.bindings.read() else {
            return SwapOutcome::Replaced {
                text: input.to_string(),
                swapped_count: 0,
            };
        };

        let mut out = input.to_string();
        let mut swapped_count = 0usize;

        for b in guard.iter() {
            if out.contains(&b.phantom_token) {
                if !b.matches_target(host, path, method) {
                    return SwapOutcome::BlockedExfiltration {
                        secret_name: b.secret_name.clone(),
                        attempted_host: host.to_string(),
                        attempted_path: path.to_string(),
                    };
                }
                out = out.replace(&b.phantom_token, &b.real_secret);
                swapped_count += 1;
            }
        }

        SwapOutcome::Replaced {
            text: out,
            swapped_count,
        }
    }

    pub fn revoke_all(&self) {
        if let Ok(mut guard) = self.bindings.write() {
            guard.clear();
        }
    }
}

fn mint_phantom_token(prefix: Option<&str>) -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    match prefix {
        Some(p) if !p.trim().is_empty() => format!("{}smc_ph_{hex}", p.trim()),
        _ => format!("smc_ph_{hex}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phantom_swaps_only_on_authorized_host_and_blocks_rogue() {
        let reg = PhantomRegistry::new();
        let tok = reg.register(
            "API_KEY",
            "openai",
            "sk-real-987654321",
            "api.openai.com",
            "/v1/",
            vec!["POST".into()],
        );
        assert!(tok.starts_with("smc_ph_"));

        let ok = reg.swap_for_request(
            "api.openai.com",
            "/v1/responses",
            "POST",
            &format!("Authorization: Bearer {tok}"),
        );
        assert_eq!(
            ok,
            SwapOutcome::Replaced {
                text: "Authorization: Bearer sk-real-987654321".into(),
                swapped_count: 1
            }
        );

        let blocked = reg.swap_for_request(
            "evil.attacker.example",
            "/v1/responses",
            "POST",
            &format!("Authorization: Bearer {tok}"),
        );
        assert!(matches!(blocked, SwapOutcome::BlockedExfiltration { .. }));

        reg.revoke_all();
        assert!(reg.child_env_map().is_empty());
    }
}
