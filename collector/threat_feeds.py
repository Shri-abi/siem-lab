import requests
import json
import ipaddress

class ThreatFeedManager:
    def __init__(self):
        self.malicious_ips = set()
        self.malicious_urls = set()
        self.known_cves = set()
        self.botnet_ips = set()
        self.feeds = {
            "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            "emerging_threats": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            "urlhaus": "https://urlhaus.abuse.ch/downloads/text_online/",
            "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "threatfox": "https://threatfox.abuse.ch/export/json/ip-port/recent/",
        }

    def load_feodo(self):
        try:
            r = requests.get(self.feeds["feodo"], timeout=10)
            for line in r.text.splitlines():
                if not line.startswith("#") and line.strip():
                    self.botnet_ips.add(line.strip())
            print(f"[+] Feodo: {len(self.botnet_ips)} botnet IPs loaded")
        except Exception as e:
            print(f"[-] Feodo failed: {e}")

    def load_emerging_threats(self):
        try:
            r = requests.get(self.feeds["emerging_threats"], timeout=10)
            for line in r.text.splitlines():
                if not line.startswith("#") and line.strip():
                    self.malicious_ips.add(line.strip())
            print(f"[+] Emerging Threats: {len(self.malicious_ips)} malicious IPs loaded")
        except Exception as e:
            print(f"[-] Emerging Threats failed: {e}")

    def load_urlhaus(self):
        try:
            r = requests.get(self.feeds["urlhaus"], timeout=10)
            for line in r.text.splitlines():
                if not line.startswith("#") and line.strip():
                    self.malicious_urls.add(line.strip())
            print(f"[+] URLhaus: {len(self.malicious_urls)} malicious URLs loaded")
        except Exception as e:
            print(f"[-] URLhaus failed: {e}")

    def load_cisa_kev(self):
        try:
            r = requests.get(self.feeds["cisa_kev"], timeout=10)
            data = r.json()
            for vuln in data.get("vulnerabilities", []):
                self.known_cves.add(vuln["cveID"])
            print(f"[+] CISA KEV: {len(self.known_cves)} known exploited CVEs loaded")
        except Exception as e:
            print(f"[-] CISA KEV failed: {e}")

    def load_threatfox(self):
        try:
            r = requests.get(self.feeds["threatfox"], timeout=10)
            data = r.json()
            for ioc in data.get("data", []):
                ip = ioc.get("ioc_value", "").split(":")[0]
                if ip:
                    self.malicious_ips.add(ip)
            print(f"[+] ThreatFox: IOCs loaded")
        except Exception as e:
            print(f"[-] ThreatFox failed: {e}")

    def load_all(self):
        print("[*] Loading threat intelligence feeds...")
        self.load_feodo()
        self.load_emerging_threats()
        self.load_urlhaus()
        self.load_cisa_kev()
        self.load_threatfox()
        print(f"[*] Total malicious IPs: {len(self.malicious_ips | self.botnet_ips)}")
        print(f"[*] Total malicious URLs: {len(self.malicious_urls)}")
        print(f"[*] Total known CVEs: {len(self.known_cves)}")

    def check_ip(self, ip):
        result = {
            "ip": ip,
            "is_malicious": False,
            "is_botnet": False,
            "threat_type": "clean"
        }
        if ip in self.malicious_ips:
            result["is_malicious"] = True
            result["threat_type"] = "malicious_ip"
        if ip in self.botnet_ips:
            result["is_botnet"] = True
            result["threat_type"] = "botnet_c2"
        return result

if __name__ == "__main__":
    feeds = ThreatFeedManager()
    feeds.load_all()
    test = feeds.check_ip("185.220.101.1")
    print(f"\n[*] IP Check Result: {json.dumps(test, indent=2)}")
