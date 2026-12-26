//! 방화벽 API(`INetFwPolicy2`)

use chrono::Local;
use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IDispatch,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, IUnknown, Interface};

use super::rules::{ALL_PROFILES, ANY, Own, Rule, Rules, TCP, UDP, tidy_ports};
use crate::core::error::{Error, Result};
use crate::core::model::{Profile, RuleId, Unread};

pub struct Firewall(INetFwPolicy2);

type Found = (Rule, INetFwRule);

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

    pub fn rules(&self) -> Result<Rules> {
        let (found, skipped) = self.inbound()?;
        Ok(Rules {
            list: found.into_iter().map(|(rule, _)| rule).collect(),
            skipped,
        })
    }

    /// 들어오는 규칙과 통째로 못 읽은 규칙. 하나를 못 읽어도 나머지는 계속 읽는다.
    fn inbound(&self) -> Result<(Vec<Found>, Vec<Unread>)> {
        let mut found = Vec::new();
        let mut skipped = Vec::new();
        let mut skip = |e: windows::core::Error| {
            skipped.push(Unread {
                rule: String::new(),
                field: "rule",
                reason: e.to_string(),
            });
        };
        // SAFETY: COM 객체는 이 함수 안에서만 쓰고, 한 번에 한 칸씩 받는다.
        unsafe {
            let list: IEnumVARIANT = self.0.Rules()?._NewEnum()?.cast()?;
            loop {
                let mut item = [VARIANT::default()];
                let mut count = 0;
                if let Err(e) = list.Next(&mut item, &mut count).ok() {
                    // 같은 자리에서 되풀이해 실패할 수 있어 여기서 멈춘다.
                    skip(e);
                    break;
                }
                if count == 0 {
                    break;
                }
                match as_rule(&item[0]) {
                    Ok(rule) if rule.Direction() == Ok(NET_FW_RULE_DIR_OUT) => {}
                    Ok(rule) => found.push((describe(&rule), rule)),
                    Err(e) => skip(e),
                }
            }
        }
        Ok((found, skipped))
    }

    /// 이름, 방향, 프로그램, 프로토콜, 포트가 모두 같은 차단 규칙
    pub fn block_rules_enabled(&self, ids: &[RuleId]) -> Result<Vec<bool>> {
        let rules = self.rules()?;
        Ok(rules
            .list
            .iter()
            .filter(|r| r.is_block_in(ids))
            .map(|r| r.enabled)
            .collect())
    }

    pub fn enable_block_rules(&self, ids: &[RuleId], enabled: bool) -> Result<()> {
        for (rule, com) in self.inbound()?.0 {
            if rule.is_block_in(ids) {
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

    /// 이 앱이 넣은 규칙 하나를 지운다. API는 이름으로만 지워, 이름이 같은 다른 규칙이 있으면 이름부터 바꾼다.
    pub fn remove(&self, own: &Own, port: Option<u16>, program: Option<&str>) -> Result<()> {
        let named: Vec<Found> = self.inbound()?.0;
        let named: Vec<Found> = named
            .into_iter()
            .filter(|(rule, _)| rule.name == own.name)
            .collect();
        let same = |rule: &Rule| {
            rule.as_own().as_ref() == Some(own)
                && port.is_none_or(|port| rule.ports == port.to_string())
                && rule
                    .program
                    .eq_ignore_ascii_case(program.unwrap_or_default())
        };
        let Some((_, com)) = named.iter().find(|(rule, _)| same(rule)) else {
            return Err(Error::failed(
                "unreadable_state",
                "지울 규칙을 찾지 못했습니다.",
            ));
        };
        if named.len() == 1 {
            return self.remove_named(&own.name);
        }
        let name = format!("{}-{:x}", own.name, Local::now().timestamp_micros());
        unsafe { com.SetName(&BSTR::from(&name)) }?;
        self.remove_named(&name)
    }

    /// 이름의 앞부분은 부르는 쪽이 확인한다.
    pub fn remove_named(&self, name: &str) -> Result<()> {
        Ok(unsafe { self.0.Rules()?.Remove(&BSTR::from(name)) }?)
    }
}

/// 방화벽은 규칙을 `VT_DISPATCH`로 낸다. `IUnknown` 변환은 `VT_UNKNOWN`만 받아 둘 다 본다.
fn as_rule(item: &VARIANT) -> windows::core::Result<INetFwRule> {
    match IDispatch::try_from(item) {
        Ok(rule) => rule.cast(),
        Err(_) => IUnknown::try_from(item)?.cast(),
    }
}

/// 못 읽은 속성은 가장 넓은 값으로 두고 `unread`에 적는다. 맞는지 가릴 때 `Maybe`가 된다.
fn describe(rule: &INetFwRule) -> Rule {
    // SAFETY: 읽기만 한다.
    unsafe {
        let mut unread = Vec::new();
        let name = text(&mut unread, "name", rule.Name());
        let direction = rule.Direction();
        read(&mut unread, "direction", direction, NET_FW_RULE_DIR_IN);
        let action = rule.Action().map(|a| Some(a == NET_FW_ACTION_ALLOW));
        let protocol = read(&mut unread, "protocol", rule.Protocol(), ANY);
        // 포트가 없는 프로토콜에서는 읽기가 실패할 수 있어 묻지 않는다.
        let has_ports = matches!(protocol, TCP | UDP);
        let mut ports = |field, get: &dyn Fn() -> windows::core::Result<BSTR>| {
            if has_ports {
                tidy_ports(&text(&mut unread, field, get()))
            } else {
                String::new()
            }
        };
        let local_ports = ports("local_ports", &|| rule.LocalPorts());
        let remote_ports = ports("remote_ports", &|| rule.RemotePorts());
        let program = text(&mut unread, "program", rule.ApplicationName());
        let remote = text(&mut unread, "remote_addresses", rule.RemoteAddresses());
        let local = text(&mut unread, "local_addresses", rule.LocalAddresses());
        let service = text(&mut unread, "service", rule.ServiceName());
        let types = text(&mut unread, "interface_types", rule.InterfaceTypes());
        let who = rule.cast::<INetFwRule3>();
        let mut who = |field, get: fn(&INetFwRule3) -> windows::core::Result<BSTR>| {
            text(&mut unread, field, who.clone().and_then(|r| get(&r)))
        };
        let package = who("package", |r| r.LocalAppPackageId());
        let owner = who("owner", |r| r.LocalUserOwner());
        let users = [
            who("local_users", |r| r.LocalUserAuthorizedList()),
            who("remote_users", |r| r.RemoteUserAuthorizedList()),
            who("remote_machines", |r| r.RemoteMachineAuthorizedList()),
        ];
        let any = |value: &str| value.is_empty() || value == "*";
        let mut described = Rule {
            enabled: read(&mut unread, "enabled", rule.Enabled(), true.into()).into(),
            allow: read(&mut unread, "action", action, None),
            protocol,
            ports: local_ports,
            // 윈도우 11이 스토어 앱에 넣는 규칙은 패키지를 알리지 않고 사용자만 알린다.
            store: !package.is_empty() || (program.is_empty() && !owner.is_empty()),
            program: expand(&program),
            profiles: read(&mut unread, "profiles", rule.Profiles(), ALL_PROFILES),
            conditional: !any(&remote)
                || !any(&local)
                || !any(&remote_ports)
                || !service.is_empty()
                || !owner.is_empty()
                || users.iter().any(|list| !list.is_empty())
                || !(types.is_empty() || types.eq_ignore_ascii_case("all")),
            name,
            unread,
        };
        for item in &mut described.unread {
            item.rule.clone_from(&described.name);
        }
        described
    }
}

fn read<T>(
    unread: &mut Vec<Unread>,
    field: &'static str,
    value: windows::core::Result<T>,
    fallback: T,
) -> T {
    value.unwrap_or_else(|e| {
        unread.push(Unread {
            rule: String::new(),
            field,
            reason: e.to_string(),
        });
        fallback
    })
}

fn text(
    unread: &mut Vec<Unread>,
    field: &'static str,
    value: windows::core::Result<BSTR>,
) -> String {
    String::from_utf16_lossy(&read(unread, field, value, BSTR::new()))
}

/// `%SystemRoot%\system32\...`처럼 적힌 경로를 편다.
fn expand(path: &str) -> String {
    let Some((name, rest)) = path.strip_prefix('%').and_then(|p| p.split_once('%')) else {
        return path.into();
    };
    std::env::var(name).map_or_else(|_| path.into(), |value| value + rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 메모리에만 만든 규칙 객체를 쓴다. 방화벽을 읽거나 바꾸지 않는다.
    #[test]
    fn reads_rules_handed_over_as_dispatch_or_unknown() {
        let rule: INetFwRule = unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let rule: INetFwRule =
                CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).unwrap();
            rule.SetName(&BSTR::from("예시 규칙")).unwrap();
            rule
        };
        let dispatch = VARIANT::from(rule.cast::<IDispatch>().unwrap());
        let unknown = VARIANT::from(rule.cast::<IUnknown>().unwrap());
        for item in [dispatch, unknown] {
            assert_eq!(describe(&as_rule(&item).unwrap()).name, "예시 규칙");
        }
        assert!(as_rule(&VARIANT::from(1)).is_err());
    }

    #[test]
    fn reads_whose_rule_it_is() {
        let rule: INetFwRule3 = unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let rule: INetFwRule =
                CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).unwrap();
            rule.cast().unwrap()
        };
        let plain = describe(&rule);
        assert!(!plain.store && !plain.conditional && plain.unread.is_empty());
        unsafe { rule.SetLocalUserOwner(&BSTR::from("S-1-5-18")) }.unwrap();
        let owned = describe(&rule);
        assert!(owned.store && owned.conditional);
    }
}
