//! Тесты `SO_PEERCRED`: список разрешённых uid/gid и реальный socketpair.

use super::*;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

#[test]
fn policy_allows_root_and_configured_ids_only() {
    let root = PeerCred {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let user = PeerCred {
        pid: 2,
        uid: 1000,
        gid: 1000,
    };
    let strict = PeerPolicy::root_only();
    assert!(strict.allows(&root));
    assert!(!strict.allows(&user));

    let with_user = PeerPolicy::new(vec![1000], vec![]);
    assert!(with_user.allows(&user));
    assert!(with_user.allows(&root));

    let with_group = PeerPolicy::new(vec![], vec![1000]);
    assert!(with_group.allows(&user));
    assert!(!with_group.allows(&PeerCred {
        pid: 3,
        uid: 1001,
        gid: 1001,
    }));
}

#[test]
fn peer_cred_comes_from_real_socket() {
    let (left, right) = UnixStream::pair().unwrap();
    let cred = peer_cred(left.as_raw_fd()).unwrap();
    let expected_uid = unsafe { libc::getuid() };
    let expected_gid = unsafe { libc::getgid() };
    assert_eq!(cred.uid, expected_uid);
    assert_eq!(cred.gid, expected_gid);
    assert!(cred.pid > 0);
    let _ = right;

    let policy = PeerPolicy::new(vec![expected_uid], vec![]);
    assert!(authorized(left.as_raw_fd(), &policy));
    let granted = authorize(left.as_raw_fd(), &policy).unwrap();
    assert_eq!(granted.uid, expected_uid);
    assert_eq!(granted.gid, expected_gid);
    assert_eq!(authorize(left.as_raw_fd(), &PeerPolicy::root_only()), None);
    assert!(!authorized(left.as_raw_fd(), &PeerPolicy::root_only()) && expected_uid != 0);
    let file = std::fs::File::open("/dev/null").unwrap();
    assert!(peer_cred(file.as_raw_fd()).is_err());
    assert!(!authorized(file.as_raw_fd(), &policy));
}
