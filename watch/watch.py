#!/usr/bin/env python3
"""Watches Seal sites (seal.legalmachines.org, seal.dzyza.com)
for signs that someone other than GitHub Pages serves them. Two places that
do not depend on each other run it: this server every 10 minutes
(mail-reader-watch.timer), and GitHub Actions in legal-machines/reader every
10 too (watch.yml starts watch-check.yml, with watch/watch.py, a copy of
this file). cron-job.org starts watch.yml, with a 15 minute fallback.

  reader-watch.py server          on the host: the webmail's alert file
                                  (/var/lib/mail-status/reader-alert.json) and
                                  a note to each domain's postmaster on a change
  reader-watch.py github FILE     the independent check, including the webmail
                                  files and the public keys in keys.json
  reader-watch.py notify RUN      notify the owner of an alarm in that run
  reader-watch.py expected        prints FILE for the webmail as deployed
                                  (scripts/watch-sync.sh, after deploy.sh)

A problem is any of these:
 - a domain's delegation at its registry is not deSEC's (NS), or its DS does
   not match deSEC's key, or a DS that was there is gone;
 - seal.<domain> or openpgpkey.<domain> at deSEC is not a CNAME to
   legal-machines.github.io;
 - a certificate for seal.<domain> or openpgpkey.<domain> (the Web Key
   Directory, where other people's apps take our keys) in the Certificate Transparency logs
   (Cert Spotter, with crt.sh as a second index) whose key GitHub Pages does not serve, half an
   hour after it was issued: a certificate is what someone who took the name
   would need first;
 - a reader file served other than its repository's SHA256SUMS, unless it is
   that of one of its recent commits within six hours of the last (GitHub
   Pages catching up, named in a note), or the last commit is under 20
   minutes old (not verified until then); or (github mode) a webmail file
   other than FILE says, unless FILE changed in the last 20 minutes;
 - our public keys other than GitHub holds them (watch/keys.json in
   legal-machines/reader, made by its make-keys.py from the keys it
   publishes): a fingerprint on https://mail.<domain>/encryption that is not
   ours, or ours missing there, or a key for one of our addresses, served by
   the Web Key Directory (openpgpkey.<domain>) or by the guide's download
   (/encryption/key), that is not exactly our key with that address's user ID
   alone, or no key at all. Both are asked by the WKD hash of the address's
   local part, so the watch knows no addresses. The host's own run reads
   keys.json from GitHub, never from this server.
A run ends in one of three states. ALARM: a problem. UNVERIFIED: no problem
found, but a check could not be done (the network, a timeout, an API's limit
or error, an answer that cannot be read, a file that cannot be fetched), so
the run cannot say all is well. The GitHub check fails at its own Verified
step, so the host and the notification job can tell it from a problem. OK: every
check was done and found nothing. A file that differs stays a problem when
GitHub's history cannot be read: nothing then says a publish is on its way.
"""
import base64
import collections
import concurrent.futures
import datetime
import email.utils
import hashlib
import http.client
import json
import os
import re
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

READERS = {"legalmachines.org": ("seal.legalmachines.org", "legal-machines/reader"),
           "dzyza.com": ("seal.dzyza.com", "legal-machines/reader2")}
MAIL_SITES = ["https://mail.legalmachines.org", "https://mail.dzyza.com"]
# Mail's and, on Calendar's, Boards' and Decks' pages, theirs: all from the same origin.
MAIL_FILES = ["/static/app.js", "/static/app.css", "/static/work.js", "/static/work.css", "/static/deck.js", "/static/deck.css"]
NAMESERVERS = {"ns1.desec.io.", "ns2.desec.org."}
PAGES_NAME = "legal-machines.github.io."
PAGES_IPS = ["185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"]
CERT_GRACE = 30 * 60      # GitHub serves a certificate it got within minutes
CERT_RECENT = 3 * 86400   # older issuances were weighed before
CT_SEARCH_TIME = 75       # per domain, including time spent waiting for a retry
SPOTTER = "https://api.certspotter.com/v1/issuances?"
CRT_SH = "https://crt.sh/?"
SETTLING = 20 * 60        # GitHub Pages and raw.githubusercontent.com caches
STATE = "/var/lib/mail-status/reader-watch.json"
ALERT = "/var/lib/mail-status/reader-alert.json"
PINS = "/var/lib/mail-status/reader-pins.json"  # what this Mac published last (publish.sh), sent here directly
ACTIONS = "https://api.github.com/repos/legal-machines/reader/actions"
RUNS = ACTIONS + "/runs"
WATCH_RUNS = RUNS + "?branch=main&status=completed&per_page=50"
CHECK_RUNS = ACTIONS + "/workflows/watch-check.yml/runs?branch=main&status=completed&per_page=30"
CHECK_PATH = ".github/workflows/watch-check.yml"
KEYS_URL = "https://raw.githubusercontent.com/legal-machines/reader/main/watch/keys.json"
ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

notes = []
unverified = []  # checks that could not be done: the run cannot say all is well
retries_left = 4  # requests tried again in this run (fetch)
RETRY_PAUSE = 3
MAX_RETRY_WAIT = 60  # non-CT checks. The two CT searches have their own deadlines.
retry_wait_left = MAX_RETRY_WAIT
EXIT = {"OK": 0, "ALARM": 1, "UNVERIFIED": 3}


def outcome(problems):
    return "ALARM" if problems else "UNVERIFIED" if unverified else "OK"


def now():
    return time.time()


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def retry_after(value):
    if re.fullmatch(r"[0-9]{1,6}", value):
        return int(value)
    try:
        return email.utils.parsedate_to_datetime(value).timestamp() - now()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def fetch(url, timeout=20):
    """Retry a dropped request or server error within this run's budget.
    A 404 or a rate limit is an answer and is never retried here."""
    global retries_left, retry_wait_left
    req = urllib.request.Request(url, headers={"User-Agent": "mail-reader-watch", "Accept": "application/json, */*"})
    spotter = url.startswith(SPOTTER)
    if url.startswith(CRT_SH):
        # A second index gets one bounded attempt. Never follow a link
        # from a search result or a redirect to download a certificate.
        with ct_open(req, timeout=timeout) as r:
            if r.status != 200:
                raise ValueError("partial crt.sh response")
            return bounded_body(r, 65536 if url.startswith(CRT_SH + "d=") else 1024 * 1024), r.headers
    deadline = time.monotonic() + timeout
    retried = False
    while True:
        pause = RETRY_PAUSE
        if spotter:
            timeout = min(16, deadline - time.monotonic())
            if timeout <= 0:
                raise TimeoutError("Cert Spotter time limit")
        try:
            if spotter:
                with ct_open(req, timeout=timeout) as r:
                    if r.status != 200:
                        raise ValueError("partial Cert Spotter response")
                    return bounded_body(r, 1024 * 1024), r.headers
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(), r.headers
        except OSError as e:
            if isinstance(e, urllib.error.HTTPError):
                if e.code < 500:
                    raise
                if e.code == 503 and e.headers and e.headers.get("Retry-After"):
                    delay = retry_after(e.headers["Retry-After"].strip())
                    if delay is None:
                        raise
                    pause = max(pause, delay)
            if spotter:
                # Keep the retry inside this search, without taking time
                # or tries away from the checks on the main thread.
                if retried or pause > 45 or deadline - time.monotonic() < pause + 1:
                    raise
                retried = True
            else:
                if retries_left <= 0 or retry_wait_left < pause:
                    raise
                retries_left -= 1
                retry_wait_left -= pause
        time.sleep(pause)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def ct_open(req, timeout):
    return urllib.request.build_opener(NoRedirect).open(req, timeout=timeout)


def bounded_body(response, limit):
    data = response.read(limit + 1)
    if len(data) > limit or int(response.headers.get("Content-Length", len(data))) != len(data):
        raise ValueError("invalid CT response length")
    return data


def fetch_json(url):
    return json.loads(fetch(url)[0])


def error_name(error):
    return f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__


def read_json(path):
    with open(path) as f:
        return json.load(f)


# ---- DNS, asked of the registries and of deSEC directly (dig).
def records(server, name, kind):
    name = name.rstrip(".").lower() + "."
    out = subprocess.run(["dig", "+norec", "+noall", "+answer", "+authority", "+time=5", "+tries=2", f"@{server}", name, kind],
                         capture_output=True, text=True, timeout=60).stdout
    found = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[0].lower() == name and parts[3] == kind:
            found.append(parts[4].strip())
    return found


def registry_servers(domain):
    tld = domain.rsplit(".", 1)[1] + "."
    out = subprocess.run(["dig", "+short", tld, "NS"], capture_output=True, text=True, timeout=60).stdout.split()
    return sorted(out)[:3]


def ds_at_registry(domain, servers):
    """The DS records the registry publishes, asked of its servers in turn, and
    whether it said there are none: two servers must answer NOERROR without
    one. A server that times out or fails is not taken for one that said so,
    so a slow registry is a note, not a domain without DNSSEC."""
    name, none = domain.rstrip(".").lower() + ".", 0
    for server in servers:
        out = subprocess.run(["dig", "+norec", "+noall", "+comments", "+answer", "+time=5", "+tries=2", f"@{server}", name, "DS"],
                             capture_output=True, text=True, timeout=60).stdout
        if "status: NOERROR" not in out:
            continue
        found = [l.split(None, 4)[4].strip() for l in out.splitlines()
                 if not l.startswith(";") and len(l.split(None, 4)) == 5 and l.split()[0].lower() == name and l.split()[3] == "DS"]
        if found:
            return found, True
        none += 1
    return [], none >= 2


def ds_from_key(domain, dnskey, digest_type):
    """The DS record of a DNSKEY (RFC 4034, section 5.1.4, and appendix B)."""
    flags, protocol, algorithm, key = dnskey.split(None, 3)
    rdata = struct.pack("!HBB", int(flags), int(protocol), int(algorithm)) + base64.b64decode(key.replace(" ", ""))
    owner = b"".join(bytes([len(label)]) + label.encode() for label in domain.lower().rstrip(".").split(".")) + b"\0"
    total = sum(b if i & 1 else b << 8 for i, b in enumerate(rdata))
    tag = (total + (total >> 16)) & 0xFFFF
    digest = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}[digest_type](owner + rdata).hexdigest().upper()
    return (tag, int(algorithm), digest_type, digest)


def ds_parts(text):
    tag, algorithm, digest_type, digest = text.split(None, 3)
    return (int(tag), int(algorithm), int(digest_type), digest.replace(" ", "").upper())


def check_dns(domain, ds_required):
    """Problems with the domain's delegation and its reader's name, and the DS
    records seen (to be required from then on)."""
    problems, seen = [], []
    servers = registry_servers(domain)
    if not servers:
        unverified.append(f"{domain}: the registry's name servers could not be found")
        return problems, seen
    ns = set()
    for server in servers:
        ns = {r.lower() for r in records(server, domain, "NS")}
        if ns == NAMESERVERS:
            break
    if not ns:
        unverified.append(f"{domain}: the registry did not answer for NS")
    elif ns != NAMESERVERS:
        problems.append(f"{domain} is delegated to {', '.join(sorted(ns))} at its registry, not to deSEC")
    ds_list, answered = ds_at_registry(domain, servers)
    ds = [ds_parts(r) for r in ds_list]
    seen = [" ".join(map(str, d)) for d in ds]
    if ds:
        keys = [k for k in records("ns1.desec.io", domain, "DNSKEY") if k.split()[0] == "257"]
        if not keys:
            unverified.append(f"{domain}: deSEC did not answer for DNSKEY")
        else:
            wanted = {ds_from_key(domain, k, d[2]) for k in keys for d in ds if d[2] in (1, 2, 4)}
            if not any(d in wanted for d in ds):
                problems.append(f"the DS of {domain} at its registry does not match deSEC's key")
    elif ds_required and answered:
        problems.append(f"the DS of {domain} at its registry is gone (DNSSEC is off for it)")
    elif ds_required:
        unverified.append(f"{domain}: the registry did not answer for DS")
    # The reader, and the Web Key Directory (other people's apps take our keys
    # from it), are GitHub Pages sites.
    for host in (READERS[domain][0], f"openpgpkey.{domain}"):
        cname = [c.lower() for c in records("ns1.desec.io", host, "CNAME")]
        if not cname and not records("ns1.desec.io", host, "A"):
            unverified.append(f"{host}: deSEC did not answer")
        elif cname != [PAGES_NAME]:
            problems.append(f"{host} points to {', '.join(cname) or 'an address'} at deSEC, not to GitHub Pages")
    return problems, seen


# ---- Certificates: what the CT logs list against what GitHub Pages serves.
Certificate = collections.namedtuple("Certificate", "start end key digest serial", defaults=[None])
CT_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError,
             OverflowError, RecursionError, http.client.HTTPException, subprocess.SubprocessError)


def certificate(host, der):
    """Use the same OpenSSL representation for Pages and the CT certificate.
    A precertificate may have a different file hash but the same public key."""
    data = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-serial", "-dates", "-pubkey", "-text"],
                          input=der, capture_output=True, timeout=3, check=True).stdout
    fields = dict(line.split(b"=", 1) for line in data.splitlines()
                  if line.startswith((b"serial=", b"notBefore=", b"notAfter=")))
    names = re.search(rb"(?m)^\s*X509v3 Subject Alternative Name:[ \t]*(?:critical)?\s*\n[ \t]*([^\r\n]+)", data)
    pub = re.search(rb"(?m)^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)-----END PUBLIC KEY-----$", data)
    if not names or not pub or b"dns:" + host.encode() not in names[1].lower().split(b", "):
        raise ValueError("certificate does not cover this name")
    spki = base64.b64decode(pub[1].replace(b"\n", b""), validate=True)
    return Certificate(ssl.cert_time_to_seconds(fields[b"notBefore"].decode()),
                       ssl.cert_time_to_seconds(fields[b"notAfter"].decode()),
                       hashlib.sha256(spki).hexdigest(), hashlib.sha256(der).hexdigest(),
                       int(fields[b"serial"], 16))


def served_certificate(host):
    """Ask GitHub's addresses directly, with normal TLS and hostname checks."""
    if host not in {name for d, (seal, _) in READERS.items() for name in (seal, f"openpgpkey.{d}")}:
        raise ValueError("unknown Pages name")
    context = ssl.create_default_context()
    for ip in PAGES_IPS:
        try:
            with socket.create_connection((ip, 443), timeout=4) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    return certificate(host, tls.getpeercert(binary_form=True))
        except OSError:
            continue
    raise OSError("GitHub Pages did not answer")


def spotter_certificates(domain):
    # One search covers Seal and the Web Key Directory. Keep the original
    # order and cursor even when the last row is for another subdomain.
    url = SPOTTER + urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    after = ""
    deadline = time.monotonic() + CT_SEARCH_TIME
    cursors = set()
    for _ in range(20):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Cert Spotter time limit")
        data, headers = fetch(url + after, timeout=remaining)
        page = json.loads(data)
        if not isinstance(page, list):
            raise ValueError("invalid Cert Spotter page")
        if not page:
            check_ct_headers(headers)
            return
        for item in page:
            start, end = parse_time(item["not_before"]), parse_time(item["not_after"])
            digest = item.get("cert_sha256") or ""
            if not isinstance(item["dns_names"], list):
                raise ValueError("invalid DNS names")
            names = {name.lower().removesuffix(".") for name in item["dns_names"]}
            if (not any(name == domain or name.endswith("." + domain) for name in names) or end <= start
                    or not re.fullmatch("[0-9a-f]{64}", item["pubkey_sha256"])
                    or (digest and not re.fullmatch("[0-9a-f]{64}", digest))):
                raise ValueError("invalid Cert Spotter issuance")
            yield names, Certificate(start, end, item["pubkey_sha256"], digest)
        check_ct_headers(headers)
        cursor = page[-1]["id"]
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= 256 or cursor in cursors:
            raise ValueError("invalid Cert Spotter cursor")
        cursors.add(cursor)
        after = "&after=" + urllib.parse.quote(cursor, safe="")
    raise ValueError("more issuances than pages read")


def spotter_history(domain):
    # Only the two watched names survive this request. A partial page can
    # still contain a finding, but cannot vouch for either name.
    matches = {READERS[domain][0]: [], f"openpgpkey.{domain}": []}
    try:
        for names, cert in spotter_certificates(domain):
            for host, records in matches.items():
                if host in names or "*." + domain in names:
                    if len(records) >= 512:
                        raise ValueError("too many watched certificates")
                    records.append(cert)
    except CT_ERRORS as e:
        return matches, error_name(e)
    return matches, None


def check_ct_headers(headers):
    if (abs(now() - email.utils.parsedate_to_datetime(headers["Date"]).timestamp()) > 900
            or not 0 <= int(headers.get("Age", 0)) <= 900 or headers.get("Content-Range")):
        raise ValueError("stale or partial certificate history")


def crt_time(value):
    # crt.sh serializes UTC timestamps without an offset.
    t = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp()


def crt_certificates(host, live):
    deadline = time.monotonic() + 18

    def read(query):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("crt.sh budget spent")
        return fetch(CRT_SH + query, timeout=min(12, left))

    data, headers = read(urllib.parse.urlencode({"q": host, "output": "json", "exclude": "expired"}))
    rows = json.loads(data)
    if not isinstance(rows, list) or not 0 < len(rows) < 256:
        raise ValueError("empty or oversized crt.sh list")
    # Require evidence for the live certificate and fetch every recent one.
    # A serial number alone says nothing about the public key.
    seen = {}
    for row in rows:
        number = row["id"]
        start, end = crt_time(row["not_before"]), crt_time(row["not_after"])
        if (type(number) is not int or not 0 < number < 2**63 or end <= start
                or host not in row["name_value"].lower().splitlines()
                or not re.fullmatch("[0-9a-fA-F]{1,64}", row["serial_number"])):
            raise ValueError("invalid crt.sh row")
        serial = int(row["serial_number"], 16)
        if now() - start >= CERT_RECENT and (start, end, serial) != (live.start, live.end, live.serial):
            continue
        if number in seen:
            if seen[number] != (start, end, serial):
                raise ValueError("conflicting crt.sh records")
            continue
        if len(seen) >= 12:
            raise ValueError("too many recent certificates")
        seen[number] = (start, end, serial)
        body, _ = read(f"d={number}")
        if body.startswith(b"-----BEGIN CERTIFICATE-----"):
            body = ssl.PEM_cert_to_DER_cert(body.decode("ascii"))
        cert = certificate(host, body)
        if (cert.start, cert.end, cert.serial) != (start, end, serial):
            raise ValueError("crt.sh record and certificate disagree")
        yield cert
    check_ct_headers(headers)
    if headers.get("Link"):
        raise ValueError("partial crt.sh list")


def check_certificates(host, history=None):
    try:
        live = served_certificate(host)
    except CT_ERRORS as e:
        unverified.append(f"{host}: GitHub Pages certificate unavailable ({error_name(e)})")
        return []
    matches, failure = history if history is not None else spotter_history(host.split(".", 1)[1])
    findings, errors = {}, []
    for source, records in (("Cert Spotter", matches[host]), ("crt.sh", crt_certificates(host, live))):
        matched = False
        try:
            for cert in records:
                if cert.key == live.key:
                    matched |= ((cert.start, cert.end) == (live.start, live.end)
                                and cert.serial in (None, live.serial))
                elif CERT_GRACE < now() - cert.start < CERT_RECENT:
                    link = f" (crt.sh/?sha256={cert.digest})" if cert.digest else ""
                    findings[cert.start, cert.key] = (f"a certificate for {host} was issued on "
                        f"{iso(cert.start)[:16].replace('T', ' ')} UTC that GitHub Pages does not serve{link}")
        except CT_ERRORS as e:
            errors.append(f"{source} {error_name(e)}")
            continue
        if source == "Cert Spotter" and failure:
            errors.append(f"{source} {failure}")
            continue
        if not matched:
            errors.append(f"{source} missing the live certificate")
            continue
        if errors:
            notes.append(f"{host}: {errors[0]}, checked through {source}")
        break
    else:
        unverified.append(f"{host}: CT logs incomplete ({', '.join(errors)})")
    return list(findings.values())


# ---- Files: the reader as served against its repository.
def recent_commits(repo):
    """The newest commits on main, newest first: (sha, time), or None."""
    try:
        return [(c["sha"], parse_time(c["commit"]["committer"]["date"]))
                for c in fetch_json(f"https://api.github.com/repos/{repo}/commits?sha=main&per_page=6")] or None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, urllib.error.URLError):
        return None


def read_sums(text):
    """{name: digest} of a SHA256SUMS file; ValueError for a line that is not
    a digest and a name."""
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("not a SHA-256")
        out[name.strip().lstrip("*")] = digest
    return out


def check_files(host, repo):
    """Problems with the reader's files as served, against its repository's
    SHA256SUMS. A file that cannot be fetched, or sums that cannot be read,
    leave the check unverified; a file that differs is a problem, unless
    GitHub's history shows a publish it is part of, or one still on its way."""
    try:
        sums = read_sums(fetch(f"https://raw.githubusercontent.com/{repo}/main/SHA256SUMS")[0].decode())
    except (OSError, ValueError, urllib.error.URLError) as e:
        unverified.append(f"{repo}: SHA256SUMS could not be read ({type(e).__name__}): {host} not checked")
        return []
    if not sums:
        unverified.append(f"{repo}: SHA256SUMS lists no files: {host} not checked")
        return []
    differ, missing = {}, []
    for name, digest in sorted(sums.items()):
        try:
            body = fetch(f"https://{host}/{name}")[0]
        except (OSError, urllib.error.URLError):
            missing.append(name)
            continue
        got = hashlib.sha256(body).hexdigest()
        if got != digest:
            differ[name] = got
    if missing:
        unverified.append(f"{host}: {len(missing)} file(s) could not be fetched: {', '.join(missing[:8])}")
    if not differ:
        return []
    problem = lambda names: [f"{host} serves files that differ from {repo}: {', '.join(names)}"]
    commits = recent_commits(repo)
    if not commits:
        # Nothing then says a publish is on its way: unknown is not taken
        # for one.
        notes.append(f"{repo}: its commit history could not be read, so a publish on its way could not be ruled out")
        return problem(sorted(differ))
    age = now() - commits[0][1]
    if age >= 6 * 3600:
        return problem(sorted(differ))
    # GitHub Pages builds through Actions and can serve an earlier commit
    # for an hour or more when Actions is slow: a file of one of the recent
    # commits passes, for six hours (named in a note). Each commit's sums by
    # its own hash, the newest included: raw.githubusercontent.com can serve
    # main's of a few minutes before. A commit made at GitHub alone is not
    # passed by this: the host compares with this Mac's hashes too.
    known, unread = set(), 0
    for sha, _ in commits:
        try:
            known |= set(read_sums(fetch(f"https://raw.githubusercontent.com/{repo}/{sha}/SHA256SUMS")[0].decode()).items())
        except (OSError, ValueError, urllib.error.URLError):
            unread += 1
    still = sorted(n for n, got in differ.items() if (n, got) not in known)
    if len(still) < len(differ):
        notes.append(f"{host}: {len(differ) - len(still)} file(s) are those of another recent commit of {repo} (GitHub Pages catching up)")
    if unread:
        notes.append(f"{repo}: the sums of {unread} recent commit(s) could not be read")
    if still and age < SETTLING:
        # A publish minutes old: what is served may still be on its way, so
        # neither all clear nor a problem yet.
        unverified.append(f"{host}: {', '.join(still)} not as {repo} has them, {int(age // 60)} minutes after its last commit")
        return []
    return problem(still) if still else []


def check_mail(expected):
    """The webmail's static files and its pages' Content-Security-Policy, as
    they were right after the last deploy (watch/expected.json)."""
    if now() - parse_time(expected["updated"]) < SETTLING:
        unverified.append("the webmail was deployed in the last 20 minutes: its files not checked yet")
        return []
    problems = []
    for site, want in expected["mail"].items():
        for path in MAIL_FILES:
            if path not in want:
                # A file the last deploy's expected.json does not name yet
                # (it came with this watch): not checked, and said so.
                unverified.append(f"{site}{path} is not in watch/expected.json yet")
                continue
            try:
                body = fetch(site + path)[0]
            except (OSError, urllib.error.URLError):
                unverified.append(f"{site}{path} could not be fetched")
                continue
            if hashlib.sha256(body).hexdigest() != want.get(path):
                problems.append(f"{site}{path} is not the file deployed on {expected['updated'][:10]}")
        try:
            csp = fetch(site + "/login")[1].get("Content-Security-Policy", "")
            if csp != want.get("csp"):
                problems.append(f"{site}/login has another Content-Security-Policy than deployed")
        except (OSError, urllib.error.URLError):
            unverified.append(f"{site}/login could not be fetched")
    return problems


# ---- Our public keys: what the server hands out against what GitHub holds.
def key_packets(data):
    """(tag, body) of each OpenPGP packet (RFC 9580, section 4.2), or None."""
    out, at = [], 0
    try:
        while at < len(data):
            head = data[at]
            at += 1
            if not head & 0x80:
                return None
            if head & 0x40:
                tag, first = head & 0x3F, data[at]
                at += 1
                if first < 192:
                    length = first
                elif first < 224:
                    length = ((first - 192) << 8) + data[at] + 192
                    at += 1
                elif first == 255:
                    length = int.from_bytes(data[at:at + 4], "big")
                    at += 4
                else:
                    return None
            else:
                tag, kind = (head >> 2) & 0x0F, head & 3
                if kind == 3:
                    return None
                length = int.from_bytes(data[at:at + (1 << kind)], "big")
                at += 1 << kind
            if at + length > len(data):
                return None
            out.append((tag, data[at:at + length]))
            at += length
    except IndexError:
        return None
    return out


def key_fingerprint(body):
    if body[:1] == b"\x04":
        return hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    if body[:1] == b"\x06":
        return hashlib.sha256(b"\x9b" + len(body).to_bytes(4, "big") + body).hexdigest().upper()
    return None


def wkd_hash(local):
    digest = hashlib.sha1(local.encode().lower()).digest()
    bits = "".join(f"{b:08b}" for b in digest)
    return "".join(ZBASE32[int(bits[i:i + 5].ljust(5, "0"), 2)] for i in range(0, len(bits), 5))


def armor_body(text):
    """The binary inside an ASCII-armored public key block, or b""."""
    lines, body, inside, headers = text.splitlines(), [], False, False
    for line in lines:
        if line.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"):
            inside, headers = True, True
        elif line.startswith("-----END PGP"):
            break
        elif inside and headers:
            if not line.strip() or ":" not in line:
                headers = False
                if line.strip():
                    body.append(line.strip())
        elif inside and not line.startswith("="):
            body.append(line.strip())
    try:
        return base64.b64decode("".join(body))
    except ValueError:
        return b""


def key_problem(data, domain, hu, fingerprint, subkeys):
    """What is wrong with a key served for the address with this WKD hash, or
    None when it is exactly ours with that address's user ID alone."""
    found = key_packets(data)
    if not found:
        return "something that is not a key"
    if sum(t == 6 for t, _ in found) != 1 or found[0][0] != 6 or any(t in (5, 7) for t, _ in found):
        return "more than one key, or not a public key"
    served = key_fingerprint(found[0][1])
    if served != fingerprint:
        return f"another key ({served or 'unknown'})"
    uids = [b for t, b in found if t == 13]
    if len(uids) != 1 or any(t == 17 for t, _ in found):
        return f"our key with {len(uids)} user IDs"
    text = uids[0].decode("utf-8", "replace")
    address = (re.search(r"<([^<>]*)>\s*$", text) or re.match(r"(.*)", text)).group(1).strip().lower()
    local, _, at = address.rpartition("@")
    if at != domain or wkd_hash(local) != hu:
        return "our key with the user ID of another address"
    if sorted(key_fingerprint(b) or "" for t, b in found if t == 14) != sorted(subkeys):
        return "our key with other subkeys"
    return None


def check_keys(expected):
    """Our public keys as served, against keys.json (see the top)."""
    if now() - parse_time(expected["updated"]) < SETTLING:
        unverified.append("keys.json changed in the last 20 minutes: keys not checked")
        return []
    problems = []
    for domain, want in expected["domains"].items():
        keys = want["keys"]
        page = f"https://mail.{domain}/encryption"
        try:
            html = fetch(page)[0].decode("utf-8", "replace")
            shown = {re.sub(r"\s+", "", f) for f in re.findall(r"\b[0-9A-F]{4}(?:\s+[0-9A-F]{4}){9}\b", re.sub(r"<[^>]*>", " ", html))}
            for fpr in sorted(shown - set(keys)):
                problems.append(f"mail.{domain}/encryption shows the fingerprint {fpr}, which is not our key")
            for fpr in sorted(set(keys) - shown):
                problems.append(f"mail.{domain}/encryption does not show our key {fpr}")
        except (OSError, urllib.error.URLError) as e:
            unverified.append(f"{page} could not be fetched ({type(e).__name__})")
        for hu, fpr in sorted(want["wkd"].items()):
            for where, url, armored in ((f"openpgpkey.{domain}", f"https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hu}", False),
                                        (f"mail.{domain}/encryption/key", f"https://mail.{domain}/encryption/key?hu={hu}", True)):
                try:
                    data = fetch(url)[0]
                except urllib.error.HTTPError as e:
                    if e.code == 404:
                        problems.append(f"{where} serves no key for one of our addresses (WKD hash {hu})")
                    else:
                        unverified.append(f"{where} answered {e.code} for WKD hash {hu}")
                    continue
                except (OSError, urllib.error.URLError) as e:
                    unverified.append(f"{where} could not be fetched for WKD hash {hu} ({type(e).__name__})")
                    continue
                wrong = key_problem(armor_body(data.decode("latin-1")) if armored else data, domain, hu, fpr, keys[fpr]["subkeys"])
                if wrong:
                    problems.append(f"{where} serves {wrong} for one of our addresses (WKD hash {hu})")
    return problems


def check_webauthn(host):
    """Nothing at /.well-known/webauthn: that file would let other sites, the
    webmail among them, ask for this site's passkeys (WebAuthn Related Origin
    Requests), and the browser reads it from the network, past Seal's worker."""
    url = f"https://{host}/.well-known/webauthn"
    try:
        fetch(url)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            unverified.append(f"{url} answered {e.code}")
        return []
    except (OSError, urllib.error.URLError) as e:
        unverified.append(f"{url} could not be asked ({type(e).__name__})")
        return []
    return [f"{url} exists: it would let other sites use this site's passkeys"]


def check_pins(state):
    """On the host: each Seal site's files against the hashes this Mac sent at
    its last publish, not against the SHA256SUMS at GitHub, so that a change
    made at GitHub alone, sums and all, shows here. Until GitHub Pages has
    built a new publish (its builds can wait an hour when Actions is slow), a
    file of a recent publish before still passes, for six hours; one in none
    of them is a problem at once."""
    try:
        with open(PINS) as f:
            pins = json.load(f)
    except (OSError, ValueError):
        unverified.append("no hashes from the last publish of Seal (reader-pins.json)")
        return []
    published = pins.get("published", "1970-01-01T00:00:00+00:00")
    if state.get("pins_published") != published:
        state["pins_before"] = state.get("pins_sites") or {}
        state["pins_sites"] = pins.get("sites", {})
        state["pins_published"] = published
    # The publish before as this watch saw it, and the last few publishes
    # the Mac sent with the newest (previous), each for six hours after the
    # newest: two publishes minutes apart leave the one between in neither
    # place otherwise.
    recent = now() - parse_time(published) < 6 * 3600
    befores = ([state.get("pins_before", {})] if recent else []) + \
              [p.get("sites", {}) for p in pins.get("previous", []) if recent and isinstance(p, dict)]
    problems, waiting = [], []
    for host, files in sorted(pins.get("sites", {}).items()):
        differ = []
        for name, digest in sorted(files.items()):
            try:
                body = fetch(f"https://{host}/{name}")[0]
            except (OSError, urllib.error.URLError):
                unverified.append(f"{host}/{name} could not be fetched")
                continue
            got = hashlib.sha256(body).hexdigest()
            if got == digest:
                continue
            if any(got == b.get(host, {}).get(name) for b in befores):
                waiting.append(f"{host}/{name}")
            else:
                differ.append(name)
        if differ:
            problems.append(f"{host} serves files other than the last publishes from the owner's Mac: {', '.join(differ[:8])}")
    if waiting:
        notes.append(f"GitHub Pages still serves the publish before for {len(waiting)} file(s)")
    return problems


def attempt(what, empty, check, *args, pending=None):
    """A check that breaks (a timeout of dig or openssl, an answer of an
    unexpected shape) is a check not done: unverified, not the end of the run."""
    before = len(unverified)
    try:
        result = check(*args)
    except Exception as e:
        unverified.append(f"{what}: the check failed ({type(e).__name__})")
        result = empty
    if pending is not None:
        # DNS also returns delegation data. Retain a confirmed finding until
        # its own check completes, even if an unrelated check succeeds.
        found = result[0] if isinstance(result, tuple) else result
        previous = pending.pop(what, [])
        if len(unverified) != before:
            for item in previous:
                if item not in found:
                    found.append(item)
            if previous:
                notes.append(f"{what}: keeping the previous warning until checked")
        if found:
            pending[what] = found[:64]
    return result


def check_all(ds_required, pending=None):
    problems, ds_seen = [], {}
    # Two searches in flight at most. Only the main thread touches findings,
    # pending warnings, notices and the retry budget of the other checks.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        histories = {domain: pool.submit(spotter_history, domain) for domain in READERS}
        for domain, (host, repo) in READERS.items():
            found, seen = attempt(f"{domain} DNS", ([], []), check_dns, domain,
                                  ds_required.get(domain, False), pending=pending)
            problems += found
            ds_seen[domain] = seen
            problems += attempt(f"{host} files", [], check_files, host, repo, pending=pending)
            problems += attempt(f"{host}/.well-known/webauthn", [], check_webauthn, host, pending=pending)
        for domain, (host, _) in READERS.items():
            names = (host, f"openpgpkey.{domain}")
            try:
                history = histories[domain].result()
            except Exception as error:
                history = ({name: [] for name in names}, error_name(error))
            for name in names:
                problems += attempt(f"{name} certificates", [], check_certificates, name, history, pending=pending)
    return problems, ds_seen


# ---- On the host.
def write_public(path, text):
    new = path + ".new"
    with open(new, "w") as f:
        f.write(text)
    os.chmod(new, 0o644)
    os.replace(new, path)


def tell_postmasters(problems, keys_wrong, domains):
    try:
        with open("/etc/rspamd/local.d/known_token") as f:
            token = f.read().strip()
    except OSError:
        token = ""
    if problems:
        subject = "Seal check: 1 problem" if len(problems) == 1 else f"Seal check: {len(problems)} problems"
        text = ("The check of Seal found:\n\n" + "".join(f"- {p}\n" for p in problems) +
                ("\nA key problem means that people get a key other than ours, or none, from our server: until it clears, check "
                 "fingerprints only against seal.<domain>/keys.html.\n" if keys_wrong else "") +
                "\nUntil this clears, the webmail opens no encrypted message and adds no key by itself; each message offers "
                "Open anyway. Look at the domain's registrar, deSEC and the GitHub repositories legal-machines/reader "
                 "and legal-machines/reader2 before opening encrypted mail.\n")
    else:
        subject = "Seal: all clear again"
        text = "The Seal check finds nothing wrong again. The webmail opens encrypted messages as before.\n"
    sent = []
    for domain in domains:
        message = (f"From: Mail server <postmaster@{domain}>\r\nTo: <postmaster@{domain}>\r\nSubject: {subject}\r\n"
                   f"Date: {email_date()}\r\nAuto-Submitted: auto-generated\r\n" + (f"X-Known-Sender: {token}\r\n" if token else "") +
                   "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + text.replace("\n", "\r\n"))
        try:
            with smtplib.SMTP("127.0.0.1", 25, timeout=20) as smtp:
                smtp.sendmail(f"postmaster@{domain}", [f"postmaster@{domain}"], message.encode())
                sent.append(domain)
        except (OSError, smtplib.SMTPException) as e:
            print(f"reader-watch: the note to postmaster@{domain} was not sent: {type(e).__name__}", file=sys.stderr)
    return sent


def email_date():
    return email.utils.formatdate()


def run_server():
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    ds_ever = state.get("ds", {})
    pending = state.get("pending", {})
    problems, ds_seen = check_all({d: bool(ds_ever.get(d)) for d in READERS}, pending)
    problems += attempt("the last publish's hashes", [], check_pins, state, pending=pending)
    # Our keys against GitHub's copy, never against one kept here.
    key_problems = attempt("our public keys", [], lambda: check_keys(fetch_json(KEYS_URL)), pending=pending)
    problems += key_problems
    for domain, seen in ds_seen.items():
        if seen:
            ds_ever[domain] = sorted(set(ds_ever.get(domain, [])) | set(seen))
    problems += attempt("the watcher at GitHub", [], check_github, state)
    old = state.get("problems", [])
    since = state.get("since") if problems and old else (iso(now()) if problems else None)
    result = outcome(problems)
    # problems (ALARM) alone stop the webmail opening encrypted mail; the
    # state, and since when checks could not be done, are there to be shown.
    unverified_since = (state.get("unverified_since") or iso(now())) if result == "UNVERIFIED" else None
    write_public(ALERT, json.dumps({"problems": problems, "since": since, "checked": iso(now()),
                                    "state": result, "unverified": unverified, "unverified_since": unverified_since}))
    # Keep a receipt per postmaster. Retry only failed deliveries and never
    # send an all-clear until a complete check passes.
    announced = state.get("announced", {domain: old for domain in READERS})
    told = state.get("told")
    if result != "UNVERIFIED":
        due = []
        for domain in READERS:
            if notice_changed(announced.get(domain, []), problems):
                due.append(domain)
            else:
                # If only some issues cleared, remember which ones remain.
                # A return of the resolved issue warrants another notice.
                announced[domain] = problems
        if due:
            for domain in tell_postmasters(problems, bool(key_problems), due):
                announced[domain] = problems
                told = iso(now())
    write_public(STATE, json.dumps({"ds": ds_ever, "pending": pending, "problems": problems, "since": since, "notes": notes, "checked": iso(now()), "told": told,
                                    "state": result, "unverified": unverified, "unverified_since": unverified_since, "announced": announced,
                                    **{k: state[k] for k in ("pins_published", "pins_sites", "pins_before", "github") if k in state}}))
    for line in problems:
        print("PROBLEM", line)
    for line in unverified:
        print("UNVERIFIED", line)
    for line in notes:
        print("note", line)
    print("state", result)


# ---- In GitHub Actions, and for it.
def notice_changed(previous, current):
    # Mail on new findings or full recovery. A new run URL alone is
    # not a new threat.
    def identity(items):
        return {re.sub(r"https://github\.com/legal-machines/reader/actions/runs/\d+", "", p) for p in items}
    return bool(identity(current) - identity(previous)) if current else bool(previous)


def completed_checks(runs):
    # Neither a notification nor a rerun of the retired workflow is a check.
    return [r for r in runs if r.get("head_branch") == "main" and r.get("status") == "completed"
            and r.get("conclusion") in ("success", "failure") and r.get("path") == CHECK_PATH]


def latest_check(url):
    runs = fetch_json(url)["workflow_runs"]
    if not isinstance(runs, list):
        raise ValueError("expected a list of runs")
    latest = max(((parse_time(r["updated_at"]), int(r["id"]), r["conclusion"] == "failure")
                  for r in completed_checks(runs)), default=None)
    if latest and latest[0] > now() + 60:
        raise ValueError("future completion")
    return latest


def check_github(state):
    # GitHub has served a week-old repository list alongside a current
    # workflow list. Either can see a new failure first.
    views = {}
    for label, url in (("workflow", CHECK_RUNS), ("repository", WATCH_RUNS)):
        try:
            views[label] = latest_check(url)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            notes.append(f"GitHub {label} history unavailable ({error_name(e)})")
    previous = state.get("github", {})
    last = previous.get("finished")
    problem = previous.get("problem")
    latest = max((view for view in views.values() if view), default=None)
    if len(views) == 2 and views["workflow"] != views["repository"]:
        for label, view in views.items():
            detail = f"run {view[1]} at {iso(view[0])}" if view else "no completed check"
            notes.append(f"GitHub {label} history: {detail}")
    if not views:
        unverified.append("the runs of the watcher at GitHub could not be read")
    elif last and (not latest or latest[:2] < (last, previous["id"])):
        # A previous observation bounds the gap. It never gives an all-clear
        # and a stale response cannot clear an alarm or reset the clock.
        unverified.append("GitHub returned older checks than already seen")
    elif not latest and len(views) < 2:
        unverified.append("GitHub's empty check history could not be confirmed")
    elif latest:
        last, number, failed = latest
        link = f"https://github.com/legal-machines/reader/actions/runs/{number}"
        if not failed:
            problem = None
        elif github_unverified({"id": number}):
            # This proves the workflow is running. It cannot clear a
            # finding in a previous run. Only success can do that.
            unverified.append(f"the watcher at GitHub could not do every check: {link}")
        else:
            problem = f"the watcher at GitHub reports a problem: {link}"
        state["github"] = {"finished": last, "id": number, "problem": problem}
    problems = [problem] if problem else []
    stopped = (last is None and len(views) == 2) or (last and views and now() - last >= 3 * 3600)
    if stopped or (previous.get("stopped") and not latest):
        state.setdefault("github", {})["stopped"] = True
        problems.append("the watcher at GitHub has finished no check for three hours: https://github.com/legal-machines/reader/actions/workflows/watch-check.yml")
    return problems


def github_unverified(run, read=None):
    """Whether a failed run of the watcher at GitHub failed only at its step
    Verified: a check it could not do, not a problem it found.
    Anything else, or jobs that cannot be read, is a problem as before."""
    try:
        jobs = (read or fetch_json)(f"{RUNS}/{int(run['id'])}/jobs").get("jobs", [])
        if len(jobs) != 1:
            return False
        steps = jobs[0]["steps"]
        failed = [s.get("name") for s in steps if s.get("conclusion") == "failure"]
        return failed == ["Verified"] and any(s.get("name") == "Check" and s.get("conclusion") == "success" for s in steps)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, urllib.error.URLError):
        return False


def actions_json(url):
    # The notification job has read-only Actions access. Poll just the
    # dispatched run, even if a second schedule has fired in the meantime.
    for attempt_number in range(3):
        try:
            body = subprocess.check_output(["gh", "api", url], timeout=15)
            return json.loads(body)
        except (subprocess.SubprocessError, ValueError):
            if attempt_number == 2:
                raise
            time.sleep(3)


def run_notify(run_id):
    """The actual check still fails on both outcomes. Only a failure
    confined to Verified is safe to leave in the log without an alert."""
    run_id = int(run_id)
    link = f"https://github.com/legal-machines/reader/actions/runs/{run_id}"
    print(f"Watch verification: {link}", flush=True)
    deadline = time.monotonic() + 660
    while time.monotonic() < deadline:
        run = actions_json(f"{RUNS}/{run_id}")
        if run["id"] != run_id or run["path"] != CHECK_PATH or run["head_branch"] != "main":
            raise RuntimeError("Unexpected Watch run")
        if run["status"] == "completed":
            if run["conclusion"] == "success":
                print("Watch completed all checks.")
                return 0
            if run["conclusion"] == "failure" and github_unverified(run, actions_json):
                print(f"::warning::UNVERIFIED. Check incomplete. See {link}")
                return 0
            print(f"::error::Watch alarm or unexpected check failure. Inspect {link}")
            return 1
        time.sleep(6)
    raise TimeoutError("Watch did not finish")


def run_github(path):
    """Exits 0 (OK), 1 (ALARM) or 3 (UNVERIFIED): watch-check.yml fails on
    either, at a step of its own."""
    with open(path) as f:
        expected = json.load(f)
    problems, _ = check_all(expected.get("ds_required", {}))
    problems += attempt("the webmail's files", [], check_mail, expected)
    keys = os.path.join(os.path.dirname(os.path.abspath(path)), "keys.json")
    if os.path.exists(keys):
        problems += attempt("our public keys", [], lambda: check_keys(read_json(keys)))
    else:
        unverified.append("no keys.json beside the expected file: keys not checked")
    result = outcome(problems)
    for line in notes:
        print(f"note: {line}")
    for line in unverified:
        print(f"::warning::not verified: {line}")
    for line in problems:
        print(f"::error::{line}")
    print(f"state: {result}")
    sys.exit(EXIT[result])


def run_expected():
    out = {"updated": iso(now()), "mail": {}, "ds_required": {}}
    for site in MAIL_SITES:
        want = {path: hashlib.sha256(fetch(site + path)[0]).hexdigest() for path in MAIL_FILES}
        want["csp"] = fetch(site + "/login")[1].get("Content-Security-Policy", "")
        out["mail"][site] = want
    for domain in READERS:
        servers = registry_servers(domain)
        out["ds_required"][domain] = bool(servers and records(servers[0], domain, "DS"))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "server":
        run_server()
    elif mode == "github" and len(sys.argv) > 2:
        run_github(sys.argv[2])
    elif mode == "notify" and len(sys.argv) == 3:
        sys.exit(run_notify(sys.argv[2]))
    elif mode == "expected":
        run_expected()
    else:
        sys.exit(__doc__)
