//! Decides whether whoever asks for sudo or polkit can be the person in front of the camera.

use std::process::Command;

const LOGINCTL: &str = "/usr/bin/loginctl";

/// True only when logind confirms a local, active session behind this request.
///
/// The environment is no help here: `pam_exec` passes only PAM's own variables, and the caller controls the rest.
#[must_use]
pub fn local(uid: u32) -> bool {
    if std::env::var("PAM_RHOST").is_ok_and(|host| !host.is_empty() && host != "localhost") {
        return false;
    }
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    if let Some(session) = session_of(&cgroup) {
        return show(&["show-session", session]).is_some_and(|text| at_the_seat(&text));
    }
    // A program started by the user's service manager, or polkit's own helper, has no session of its own.
    let Some(sessions) = show(&["show-user", &uid.to_string(), "--property=Sessions", "--value"]) else {
        return false;
    };
    let ids: Vec<&str> = sessions.split_whitespace().collect();
    if ids.is_empty() {
        return false;
    }
    show(&[&["show-session"], ids.as_slice()].concat()).is_some_and(|text| only_local(&text))
}

fn show(args: &[&str]) -> Option<String> {
    let output = Command::new(LOGINCTL).args(args).env_clear().output().ok()?;
    output.status.success().then(|| String::from_utf8(output.stdout).ok()).flatten()
}

fn session_of(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| {
        let path = line.splitn(3, ':').nth(2)?;
        let (user, scope) = path.strip_prefix("/user.slice/user-")?.split_once(".slice/session-")?;
        let session = scope.strip_suffix(".scope")?;
        (!user.contains('/') && !session.contains('/')).then_some(session)
    })
}

fn has(session: &str, line: &str) -> bool {
    session.lines().any(|known| known == line)
}

fn at_the_seat(session: &str) -> bool {
    has(session, "Remote=no")
        && has(session, "Active=yes")
        && session.lines().any(|line| line.strip_prefix("Seat=").is_some_and(|seat| !seat.is_empty()))
}

/// One session at the seat and none from the network: a remote login could have started this program too.
fn only_local(sessions: &str) -> bool {
    let sessions: Vec<&str> = sessions.split("\n\n").filter(|session| !session.trim().is_empty()).collect();
    sessions.iter().all(|session| has(session, "Remote=no")) && sessions.iter().any(|session| at_the_seat(session))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: &str = "Id=3\nSeat=seat0\nRemote=no\nClass=user\nActive=yes\n";
    const MANAGER: &str = "Id=4\nRemote=no\nClass=manager\nActive=yes\n";
    const SSH: &str = "Id=7\nRemote=yes\nRemoteHost=10.0.0.5\nClass=user\nActive=yes\n";

    #[test]
    fn the_session_comes_from_the_cgroup() {
        assert_eq!(session_of("0::/user.slice/user-1000.slice/session-7.scope\n"), Some("7"));
        assert_eq!(session_of("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n"), None);
        assert_eq!(session_of("0::/system.slice/system-polkit.slice/polkit-agent-helper@1.service\n"), None);
        assert_eq!(session_of(""), None);
        let hybrid = "4:memory:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/session-c2.scope\n0::/\n";
        assert_eq!(session_of(hybrid), Some("c2"));
    }

    #[test]
    fn a_scope_the_user_named_like_a_session_is_not_one() {
        for forged in [
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/session-3.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service/session-3.scope\n",
            "0::/user.slice/user-1000.slice/session-7.scope/session-3.scope\n",
            "0::/system.slice/session-3.scope\n",
            "0::/session-3.scope\n",
        ] {
            assert_eq!(session_of(forged), None, "{forged}");
        }
    }

    #[test]
    fn only_an_active_session_at_the_seat_counts() {
        assert!(at_the_seat(SEAT));
        assert!(!at_the_seat(MANAGER));
        assert!(!at_the_seat(SSH));
        assert!(!at_the_seat(&SEAT.replace("Active=yes", "Active=no")), "another user is on the screen");
        assert!(!at_the_seat(""), "an unknown answer is a refusal");
    }

    #[test]
    fn a_remote_login_of_the_same_user_turns_the_face_check_off() {
        assert!(only_local(&format!("{SEAT}\n{MANAGER}")));
        assert!(!only_local(&format!("{SEAT}\n{MANAGER}\n{SSH}")));
        assert!(!only_local(MANAGER));
        assert!(!only_local(""));
    }
}
