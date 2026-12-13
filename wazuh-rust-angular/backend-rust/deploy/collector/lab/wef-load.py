"""Load test for a Windows collector: plays many workgroup PCs that forward their Sysmon log.

Each made-up PC (PVLOAD-001, ...) has its own certificate from the lab CA (make-lab-certs.ps1),
asks the collector for its subscriptions and sends event batches over HTTPS 5986, as Windows
itself does. So the whole path is measured: WinRM, the event collector service, the Forwarded
Events log, the ProVigil agent, the gateway and the server.

    python wef-load.py --ip 192.168.1.100 --eps 500 --pcs 100 --seconds 120
    python wef-load.py --check          (no network: checks the made-up events)

Prints one JSON line: what was sent and acknowledged, and the run's record id range, with which
the server's copy is counted (lost and duplicate events). Lab only.
"""
import argparse, datetime as dt, html, http.client, json, re, socket, ssl, sys, tempfile, threading, time, uuid
import xml.etree.ElementTree as ET
from pathlib import Path

AUTH = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"
MAX_ENVELOPE = 512_000  # WinRM's default limit for one message
MAX_BATCH = 100
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
ENVELOPE = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
    ' xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"'
    ' xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header>'
    '<a:To>{to}</a:To><m:MachineID xmlns:m="http://schemas.microsoft.com/wbem/wsman/1/machineid" s:mustUnderstand="false">{pc}</m:MachineID>'
    '<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>'
    '<a:Action s:mustUnderstand="true">{action}</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
    '<a:MessageID>uuid:{mid}</a:MessageID><w:Locale xml:lang="en-US" s:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>'
    '<w:OperationTimeout>PT60.000S</w:OperationTimeout>{extra}</s:Header><s:Body>{body}</s:Body></s:Envelope>'
)


def event(pc, rec):
    """A Sysmon registry event (12): the size of a common forwarded event, and no rule alerts on it."""
    now = dt.datetime.now(dt.timezone.utc)
    utc, stamp = now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], now.strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
    data = [("RuleName", "-"), ("EventType", "CreateKey"), ("UtcTime", utc), ("ProcessGuid", f"{{03e3d42e-0f7f-6b1d-{rec % 10000:04}-000000008601}}"),
            ("ProcessId", str(4 * (rec % 5000) + 4)), ("Image", "C:\\Windows\\System32\\svchost.exe"),
            ("TargetObject", f"HKLM\\SOFTWARE\\ProVigilLoadTest\\Components\\{uuid.UUID(int=rec)}\\Settings\\Item{rec % 1000}"), ("User", "NT AUTHORITY\\SYSTEM")]
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data)
    msg = "Registry object added or deleted:\n" + "\n".join(f"{k}: {v}" for k, v in data)
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' "
            f"Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/><EventID>12</EventID><Version>2</Version><Level>4</Level><Task>12</Task><Opcode>0</Opcode>"
            f"<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='{stamp}'/><EventRecordID>{rec}</EventRecordID><Correlation/>"
            f"<Execution ProcessID='6940' ThreadID='8024'/><Channel>{CHANNEL}</Channel><Computer>{pc}</Computer><Security UserID='S-1-5-18'/></System>"
            f"<EventData>{fields}</EventData><RenderingInfo Culture='en-US'><Message>{msg}</Message><Level>Information</Level>"
            f"<Task>Registry object added or deleted (rule: RegistryEvent)</Task><Opcode>Info</Opcode><Channel></Channel><Provider></Provider>"
            f"<Keywords></Keywords></RenderingInfo></Event>")


def envelope(to, pc, action, extra, body):
    return ENVELOPE.format(to=to, pc=pc, action=action, mid=str(uuid.uuid4()).upper(), extra=extra, body=body).encode()


def events_envelope(to, pc, ident, first, count):
    items = "".join('<w:Event Action="http://schemas.dmtf.org/wbem/wsman/1/wsman/Event"><![CDATA[' + event(pc, first + i) + "]]></w:Event>" for i in range(count))
    mark = f'<w:Bookmark><BookmarkList><Bookmark Channel="{CHANNEL}" RecordId="{first + count - 1}" IsCurrent="true"/></BookmarkList></w:Bookmark>'
    return envelope(to, pc, "http://schemas.dmtf.org/wbem/wsman/1/wsman/Events",
                    f'<e:Identifier>{ident}</e:Identifier>{mark}<w:AckRequested/>', f"<w:Events>{items}</w:Events>")


def check():
    ns = {"w": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"}
    env = events_envelope("https://c:5986/x", "PVLOAD-001", "ID", 179_706_665_200_000, MAX_BATCH)
    got = ET.fromstring(env).findall(".//w:Event", ns)
    ids = [ET.fromstring(g.text).find(".//{*}EventRecordID").text for g in got]
    assert len(set(ids)) == MAX_BATCH and len(env) < MAX_ENVELOPE, (len(ids), len(env))
    print(f"ok: {MAX_BATCH} events, {len(env)} bytes, {len(event('PVLOAD-001', 1))} bytes an event")


def certificates(kit, names, out):
    """A client certificate per made-up PC, signed by the lab CA; the keys live in `out` only."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    key, ca, _ = pkcs12.load_key_and_certificates((kit / "ca.pfx").read_bytes(), (kit / "pass.txt").read_text("utf-8-sig").strip().encode())
    (out / "ca.pem").write_bytes(ca.public_bytes(ser.Encoding.PEM))
    mine = rsa.generate_private_key(65537, 2048)  # one key for all made-up PCs: only the names differ
    pem = mine.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    now = dt.datetime.now(dt.timezone.utc)
    for n in names:
        c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)])).issuer_name(ca.subject)
             .public_key(mine.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3))
             .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), False)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(n)]), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False).sign(key, hashes.SHA256()))
        (out / f"{n}.pem").write_bytes(c.public_bytes(ser.Encoding.PEM) + pem)


class Pc:
    def __init__(self, name, a, certs):
        self.name, self.a = name, a
        self.ctx = ssl.create_default_context(cafile=str(certs / "ca.pem"))
        self.ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # the lab CA has no key identifier
        self.ctx.load_cert_chain(str(certs / f"{name}.pem"))
        self.conn = None

    def post(self, path, data):
        if self.conn is None:
            raw = http.client.HTTPSConnection(self.a.ip, 5986, timeout=60, context=self.ctx)
            # the certificate carries the collector's name, the lab connects by address
            raw.sock = self.ctx.wrap_socket(socket.create_connection((self.a.ip, 5986), 30), server_hostname=self.a.collector)
            raw.auto_open = 0  # a closed connection comes back here, not through http.client's own connect
            self.conn = raw
        try:
            self.conn.request("POST", path, data, {"Content-Type": "application/soap+xml;charset=UTF-8", "Authorization": AUTH,
                                                   "User-Agent": "Microsoft WinRM Client", "Host": f"{self.a.collector}:5986"})
            r = self.conn.getresponse()
            raw = r.read()
            if self.conn.sock is None:
                self.conn = None  # the collector closed it
        except Exception:
            self.conn.close()
            self.conn = None
            raise
        return r.status, raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")

    def subscribe(self):
        path = "/wsman/SubscriptionManager/WEC"
        st, text = self.post(path, envelope(
            f"https://{self.a.collector}:5986{path}", self.name, "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate",
            '<w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/SubscriptionManager/Subscription</w:ResourceURI>',
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>32000</w:MaxElements></n:Enumerate>"))
        if st != 200:
            raise RuntimeError(f"subscriptions refused: HTTP {st} {text[:600]}")
        # the Sysmon subscription, told by its query; every made-up event is a Sysmon event
        for env in re.findall(r"<s:Envelope.*?</s:Envelope>", text[text.find("<s:Body"):], re.S):
            if f"Path=\"{CHANNEL}\"" in html.unescape(env):
                addr = re.search(r"<e:NotifyTo.*?<a:Address[^>]*>(.*?)</a:Address>", env, re.S).group(1)
                self.to = html.unescape(addr)
                self.path = "/" + self.to.split("/", 3)[3]
                self.ident = re.search(r"<e:NotifyTo.*?<e:Identifier[^>]*>(.*?)</e:Identifier>", env, re.S).group(1)
                return
        raise RuntimeError(f"no Sysmon subscription in the answer: {text[:1500]}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true")
    p.add_argument("--ip")
    p.add_argument("--collector", default="pvwec01")
    p.add_argument("--eps", type=int, default=100)
    p.add_argument("--pcs", type=int, default=20)
    p.add_argument("--seconds", type=int, default=30)
    p.add_argument("--ca", type=Path, default=Path("C:/ProVigilLab/certs-kit/ca"))
    a = p.parse_args()
    if a.check or not a.ip:
        return check()
    names = [f"PVLOAD-{i:03}" for i in range(1, a.pcs + 1)]
    # whole-run record ids never repeat, or the server would drop them as already received
    base, per_pc = int(time.time()) * 100_000, a.eps * a.seconds // a.pcs
    batch = max(1, min(MAX_BATCH, 5 * a.eps // a.pcs))
    every = batch * a.pcs / a.eps
    lock, tot = threading.Lock(), {"sent": 0, "acked": 0, "errors": 0}
    waits, problems = [], []
    with tempfile.TemporaryDirectory() as t:
        certificates(a.ca, names, Path(t))
        pcs = [Pc(n, a, Path(t)) for n in names]
        pcs[0].subscribe()  # a refusal shows at once, not once per PC
        go = threading.Barrier(a.pcs + 1)

        def run(i, pc):
            ok = True
            try:
                if i:
                    pc.subscribe()
            except Exception as e:
                ok = False
                with lock:
                    tot["errors"] += 1
                    problems.append(str(e)[:300])
            go.wait()
            if not ok:
                return
            due, sent, good = time.monotonic() + every * i / a.pcs, 0, True
            stop = time.monotonic() + a.seconds + 5
            while sent < per_pc and time.monotonic() < stop:
                time.sleep(max(0, due - time.monotonic()))
                n = min(batch, per_pc - sent)
                t0 = time.monotonic()
                try:
                    # a batch without an answer is sent again with the same ids, as Windows does
                    if not good:
                        pc.subscribe()  # the collector service restarted: its addresses are new
                    st, text = pc.post(pc.path, events_envelope(pc.to, pc.name, pc.ident, base + sent, n))
                    good = st == 200 and "Ack" in text
                    why = f"HTTP {st} {text[:300]}"
                except Exception as e:
                    good, why = False, str(e)[:300]
                with lock:
                    waits.append(time.monotonic() - t0)
                    tot["sent"] += n
                    if good:
                        tot["acked"] += n
                    else:
                        tot["errors"] += 1
                        problems.append(why)
                if good:
                    sent += n
                else:
                    time.sleep(1)
                due += every

        ts = [threading.Thread(target=run, args=(i, pc)) for i, pc in enumerate(pcs)]
        for x in ts:
            x.start()
        go.wait()
        t0 = time.monotonic()
        for x in ts:
            x.join()
        took = time.monotonic() - t0
    waits.sort()
    print(json.dumps({"target_eps": a.eps, "pcs": a.pcs, "batch": batch, "planned": per_pc * a.pcs, **tot, "seconds": round(took, 1),
                      "acked_eps": round(tot["acked"] / took, 1), "ack_p50_ms": round(1000 * waits[len(waits) // 2]) if waits else None,
                      "ack_p95_ms": round(1000 * waits[int(len(waits) * .95)]) if waits else None,
                      "first_record": base, "last_record": base + per_pc - 1, "problems": sorted(set(problems))[:3]}))
    return 1 if tot["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
