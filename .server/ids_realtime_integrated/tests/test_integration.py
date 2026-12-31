import json, os, tempfile, threading, time, unittest
from collector.config import load_config
from collector.pipeline import CollectorPipeline
from engine.alerts import AlertManager
from engine.detector import Detector
from engine.rules import load_rules

class Capture:
    def __init__(self): self.items=[]
    def handle(self,a): self.items.append(a)

class IntegrationTest(unittest.TestCase):
    def test_live_auth_pipeline_generates_alert(self):
        root=os.path.dirname(os.path.dirname(__file__))
        with tempfile.TemporaryDirectory() as td:
            log=os.path.join(td,"auth.log")
            open(log,"w").close()
            cfg={
                "_config_dir": root,
                "collector":{"workers":1,"queue_size":100},
                "output":{"normalized_path":os.path.join(td,"normalized.jsonl"),
                          "checkpoint_path":os.path.join(td,"checkpoint.json"),
                          "max_bytes":1000000,"backups":1},
                "alerts":{"min_severity":"low","dedupe_seconds":120,"evidence_limit":5,"console":False},
                "sources":[{"name":"auth","enabled":True,"type":"file","path":log,"parser":"linux_auth",
                            "log_type":"authentication","follow":True,"start_at":"end","resume":False}],
                "lists":{"allowed_countries":["IN"],"bad_domains":["evil-c2.example"],"approved_dhcp_servers":["192.168.1.1"]}
            }
            capture=Capture()
            manager=AlertManager(cfg["alerts"],[capture])
            rules=load_rules(os.path.join(root,"rules"),cfg["lists"])
            detector=Detector(rules,manager)
            seen=[]
            pipeline=CollectorPipeline(cfg, lambda e,s:(seen.append(e),detector.process(e)))
            t=threading.Thread(target=pipeline.run,daemon=True);t.start()
            time.sleep(0.3)
            line="Oct  6 18:30:{:02d} test sshd[1234]: Failed password for alice from 10.10.10.5 port 2222 ssh2\n"
            with open(log,"a") as f:
                for i in range(6): f.write(line.format(i)); f.flush()
            deadline=time.time()+4
            while time.time()<deadline and detector.events_seen<6: time.sleep(0.05)
            pipeline.stop(); t.join(3)
            manager.close()
            self.assertEqual(detector.events_seen,6)
            self.assertTrue(any(a["rule_id"]=="LNX-001" for a in capture.items))
            with open(os.path.join(td,"normalized.jsonl")) as f: lines=f.readlines()
            self.assertEqual(len(lines),6)
            ev=json.loads(lines[-1])
            self.assertEqual(ev["log_type"],"authentication")
            self.assertEqual(ev["src_ip"],"10.10.10.5")
            self.assertEqual(ev["status"],"failure")

if __name__=="__main__": unittest.main()
