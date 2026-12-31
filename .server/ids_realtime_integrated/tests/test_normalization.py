import json, tempfile, unittest
from collector.normalize import normalize_event
from parsers.builtin import parse_journald, parse_ufw, parse_suricata, parse_windows

class NormalizationTest(unittest.TestCase):
    def test_nested_ip_alias(self):
        e=normalize_event({"timestamp": "2026-10-06T10:00:00Z","source":{"ip":"1.2.3.4"},"destination":{"ip":"5.6.7.8"}},
                           log_type="network_flow",source="test",parser="json")
        self.assertEqual(e["src_ip"],"1.2.3.4"); self.assertEqual(e["dst_ip"],"5.6.7.8")
        self.assertIn("_ts",e)

    def test_journal_auth_is_not_duplicated(self):
        raw=json.dumps({"__REALTIME_TIMESTAMP":"1791280800000000","_HOSTNAME":"kali","SYSLOG_IDENTIFIER":"sshd",
                        "MESSAGE":"Failed password for root from 10.0.0.9 port 22 ssh2"})
        ev=parse_journald(raw,source="journal",parser="journald_json")
        self.assertEqual(len(ev),1);self.assertEqual(ev[0]["log_type"],"authentication")
        self.assertEqual(ev[0]["status"],"failure")

    def test_windows_named_auth_and_process_fields(self):
        base={"TimeCreated":"2026-10-06T10:00:00Z","MachineName":"WIN-LAB","RecordId":42}
        raw={**base,"Id":4625,"EventData":{"IpAddress":"10.0.0.8","TargetUserName":"alice"}}
        e=parse_windows(json.dumps(raw),source="win",parser="windows_event_json")[0]
        self.assertEqual(e['log_type'],'authentication');self.assertEqual(e['status'],'failure')
        self.assertEqual(e['src_ip'],'10.0.0.8');self.assertEqual(e['user'],'alice')
        raw={**base,"Id":4688,"EventData":{"NewProcessName":"powershell.exe","CommandLine":"powershell -enc AAA"}}
        e=parse_windows(json.dumps(raw),source="win",parser="windows_event_json")[0]
        self.assertEqual(e['event'],'process_creation');self.assertEqual(e['command_line'],'powershell -enc AAA')

    def test_ufw(self):
        line="Oct  6 10:00:01 kali kernel: [UFW BLOCK] IN=eth0 SRC=10.0.0.9 DST=10.0.0.1 SPT=4444 DPT=22 PROTO=TCP"
        ev=parse_ufw(line,log_type="firewall",source="ufw",parser="ufw")
        self.assertEqual(ev[0]["action"],"deny"); self.assertEqual(ev[0]["dst_port"],22)

    def test_suricata_alert(self):
        raw={"timestamp":"2026-10-06T10:00:00.000000+00:00","event_type":"alert","src_ip":"10.0.0.9","dest_ip":"10.0.0.1",
             "src_port":3333,"dest_port":80,"proto":"TCP","alert":{"signature":"Test priority 1","severity":1,"signature_id":1001}}
        ev=parse_suricata(json.dumps(raw),source="suricata",parser="suricata_eve")
        self.assertEqual(ev[0]["log_type"],"ids_ips");self.assertEqual(ev[0]["priority"],1)

if __name__=="__main__": unittest.main()
