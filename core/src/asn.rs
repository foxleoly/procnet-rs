/// 一个 IP 的归属信息
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnInfo {
    /// ASN 标识，如 "AS13335"（可能为空）
    pub asn: String,
    /// 组织名，如 "Cloudflare, Inc."
    pub org: String,
    /// 国家/地区码，如 "US"
    pub cc: String,
}

impl AsnInfo {
    /// 表格显示："AS13335 Cloudflare, Inc. US"（org 截断 26 字符）
    pub fn display(&self) -> String {
        let org: String = self.org.chars().take(26).collect();
        format!("{} {} {}", self.asn, org, self.cc).trim().to_string()
    }
}
