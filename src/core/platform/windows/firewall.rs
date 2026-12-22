//! 방화벽 API(`INetFwPolicy2`)

use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, IUnknown, Interface};

use super::rules::{Own, Rule};
use crate::core::error::{Error, Result};
use crate::core::model::{Profile, RuleId};

pub struct Firewall(INetFwPolicy2);

impl From<windows::core::Error> for Error {
    fn from(e: windows::core::Error) -> Self {
        Error::failed("windows_api", e.to_string())
    }
}

pub fn mask(profile: Profile) -> i32 {
    match profile {
        Profile::Domain => NET_FW_PROFILE2_DOMAIN.0,
        Profile::Private => NET_FW_PROFILE2_PRIVATE.0,
        Profile::Public => NET_FW_PROFILE2_PUBLIC.0,
    }
}

pub const ALL_PROFILES: i32 = NET_FW_PROFILE2_ALL.0;

impl Firewall {
    pub fn open() -> Result<Self> {
        // SAFETY: 이 스레드에서 COM을 켠 뒤에 객체를 만든다. 이미 켜져 있어도 된다.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
        }
        .map(Self)
        .map_err(|e| {
            Error::failed(
                "firewall_unavailable",
                format!("윈도우 방화벽을 읽지 못했습니다: {e}"),
            )
            .next("Windows Defender Firewall 서비스가 돌고 있는지 확인하세요.")
        })
    }

    pub fn current(&self) -> Result<i32> {
        Ok(unsafe { self.0.CurrentProfileTypes() }?)
    }

    pub fn enabled(&self, profile: Profile) -> Result<bool> {
        Ok(unsafe {
            self.0
                .get_FirewallEnabled(NET_FW_PROFILE_TYPE2(mask(profile)))
        }?
        .into())
    }

    pub fn set_enabled(&self, profile: Profile, enabled: bool) -> Result<()> {
        let profile = NET_FW_PROFILE_TYPE2(mask(profile));
        Ok(unsafe { self.0.put_FirewallEnabled(profile, enabled.into()) }?)
    }

    pub fn blocks_all(&self, profile: Profile) -> Result<bool> {
        let profile = NET_FW_PROFILE_TYPE2(mask(profile));
        Ok(unsafe { self.0.get_BlockAllInboundTraffic(profile) }?.into())
    }

    pub fn allows_by_default(&self, profile: Profile) -> Result<bool> {
        let profile = NET_FW_PROFILE_TYPE2(mask(profile));
        Ok(unsafe { self.0.get_DefaultInboundAction(profile) }? == NET_FW_ACTION_ALLOW)
    }

    /// 그룹 정책이 있으면 여기서 읽고 바꾼 값이 실제와 다를 수 있다.
    pub fn group_policy(&self) -> bool {
        let state = unsafe { self.0.LocalPolicyModifyState() };
        state != Ok(NET_FW_MODIFY_STATE_OK)
    }

    pub fn rules(&self) -> Result<Vec<Rule>> {
        Ok(self.inbound()?.into_iter().map(|(rule, _)| rule).collect())
    }

    fn inbound(&self) -> Result<Vec<(Rule, INetFwRule)>> {
        let mut found = Vec::new();
        // SAFETY: COM 객체는 이 함수 안에서만 쓰고, 한 번에 한 칸씩 받는다.
        unsafe {
            let list: IEnumVARIANT = self.0.Rules()?._NewEnum()?.cast()?;
            loop {
                let mut item = [VARIANT::default()];
                let mut count = 0;
                list.Next(&mut item, &mut count).ok()?;
                if count == 0 {
                    return Ok(found);
                }
                let rule: INetFwRule = IUnknown::try_from(&item[0])?.cast()?;
                if rule.Direction()? == NET_FW_RULE_DIR_IN {
                    found.push((describe(&rule)?, rule));
                }
            }
        }
    }

    /// 이름, 방향, 프로그램, 프로토콜, 포트가 모두 같은 차단 규칙
    pub fn block_rules_enabled(&self, ids: &[RuleId]) -> Result<Vec<bool>> {
        let rules = self.rules()?;
        Ok(rules
            .iter()
            .filter(|r| !r.allow && ids.contains(&r.id()))
            .map(|r| r.enabled)
            .collect())
    }

    pub fn enable_block_rules(&self, ids: &[RuleId], enabled: bool) -> Result<()> {
        for (rule, com) in self.inbound()? {
            if !rule.allow && ids.contains(&rule.id()) {
                unsafe { com.SetEnabled(enabled.into()) }?;
            }
        }
        Ok(())
    }

    pub fn add(&self, own: &Own, port: Option<u16>, program: Option<&str>) -> Result<()> {
        // SAFETY: 새로 만든 규칙 객체의 값을 채워 넣기만 한다. 포트는 프로토콜 다음에 넣어야 한다.
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(&own.name))?;
            rule.SetDescription(&BSTR::from("hossam-firewall이 넣은 규칙"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetProtocol(own.protocol)?;
            if let Some(port) = port {
                rule.SetLocalPorts(&BSTR::from(port.to_string()))?;
            }
            if let Some(program) = program {
                rule.SetApplicationName(&BSTR::from(program))?;
            }
            rule.SetAction(if own.allow {
                NET_FW_ACTION_ALLOW
            } else {
                NET_FW_ACTION_BLOCK
            })?;
            rule.SetProfiles(own.profiles)?;
            rule.SetEnabled(true.into())?;
            self.0.Rules()?.Add(&rule)?;
        }
        Ok(())
    }

    /// 이 앱이 넣은 규칙만 지운다. 이름은 [`Own::decode`]가 앞부분을 확인한 것이다.
    pub fn remove(&self, own: &Own) -> Result<()> {
        Ok(unsafe { self.0.Rules()?.Remove(&BSTR::from(&own.name)) }?)
    }
}

fn describe(rule: &INetFwRule) -> Result<Rule> {
    let text =
        |value: windows::core::Result<BSTR>| String::from_utf16_lossy(&value.unwrap_or_default());
    let any = |value: &str| value.is_empty() || value == "*";
    // SAFETY: 읽기만 한다. ICMP 규칙처럼 없는 값은 빈 글로 받는다.
    unsafe {
        let types = text(rule.InterfaceTypes());
        Ok(Rule {
            name: String::from_utf16_lossy(&rule.Name()?),
            enabled: rule.Enabled()?.into(),
            allow: rule.Action()? == NET_FW_ACTION_ALLOW,
            protocol: rule.Protocol()?,
            ports: text(rule.LocalPorts()),
            program: expand(&text(rule.ApplicationName())),
            profiles: rule.Profiles()?,
            conditional: !any(&text(rule.RemoteAddresses()))
                || !any(&text(rule.LocalAddresses()))
                || !any(&text(rule.RemotePorts()))
                || !text(rule.ServiceName()).is_empty()
                || !(types.is_empty() || types.eq_ignore_ascii_case("all")),
        })
    }
}

/// `%SystemRoot%\system32\...`처럼 적힌 경로를 편다.
fn expand(path: &str) -> String {
    let Some((name, rest)) = path.strip_prefix('%').and_then(|p| p.split_once('%')) else {
        return path.into();
    };
    std::env::var(name).map_or_else(|_| path.into(), |value| value + rest)
}
