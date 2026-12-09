#!/usr/bin/env python3
"""Forward Authelia authentication events to Wazuh as syslog/UDP in a simple
key=value format a Wazuh decoder can parse (src/event/path/remote/from).

Source of truth is Authelia's own SQLite `authentication_logs` table (what its
regulation engine uses), not the text log: it records BOTH successes and failures
plus the `banned` flag and the client IP. We poll it read-only by autoincrement id
and persist the last id in state/forward.pos, so every attempt ships exactly once and
a restart resumes where it left off.

Only username (directory data), client IP and the success/fail/ban verdict leave the
box -- never a password, cookie or token. Datagrams are paced so a password-spray's
burst of rows is not lost to UDP drop before the correlation rule can count them.

Env:
  WAZUH_SYSLOG   host:port of the Wazuh syslog (UDP) input   (default 10.0.0.20:514)
"""
import os, re, socket, sqlite3, time

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "config", "db.sqlite3")
POS = os.path.join(HERE, "state", "forward.pos")
_h, _, _p = os.environ.get("WAZUH_SYSLOG", "10.0.0.20:514").partition(":")
WAZUH = (_h, int(_p or 514))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def sani(v, default="-"):
    v = re.sub(r"\s+", "_", str(v)).strip("_")
    v = re.sub(r"[^A-Za-z0-9._:@-]", "", v)
    return v or default


def load_pos():
    try:
        return int(open(POS).read().strip())
    except Exception:
        return 0


def save_pos(n):
    os.makedirs(os.path.dirname(POS), exist_ok=True)
    tmp = POS + ".tmp"
    open(tmp, "w").write(str(n))
    os.replace(tmp, POS)


def event_of(successful, banned):
    if int(banned):
        return "ban"
    return "auth_success" if int(successful) else "auth_fail"


def send(ev, user, ip):
    ts = time.strftime("%b %e %H:%M:%S")
    ip = sani(ip, "127.0.0.1")
    msg = (f"<14>{ts} fedora authelialab: src=authelia event={sani(ev)} "
           f"path={sani(user)} remote={ip} from={ip}")
    s.sendto(msg.encode(), WAZUH)
    print(msg, flush=True)
    time.sleep(0.12)  # pace: unspaced UDP bursts to a remote manager get dropped


def poll_once(last):
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    try:
        rows = con.execute(
            "select id,successful,banned,username,remote_ip from authentication_logs "
            "where id>? order by id asc", (last,)).fetchall()
    finally:
        con.close()
    for rid, successful, banned, user, ip in rows:
        send(event_of(successful, banned), user, ip)
        last = rid
    return last


def main():
    last = load_pos()
    if last == 0:
        try:
            con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
            last = int(con.execute("select coalesce(max(id),0) from authentication_logs").fetchone()[0])
            con.close()
            save_pos(last)
        except Exception:
            pass
    while True:
        try:
            new = poll_once(last)
            if new != last:
                last = new
                save_pos(last)
        except Exception:
            pass
        time.sleep(3)


if __name__ == "__main__":
    main()
