import time
from collections import defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP
from alertes import alerter, envoyer_dashboard

SEUIL_BRUTE_FORCE = 10
FENETRE_BRUTE_FORCE = 5
SEUIL_PORT_SCAN = 15
FENETRE_PORT_SCAN = 10

connexions = defaultdict(list)
ports_scanes = defaultdict(set)
alertes = []

def log_alerte(type_alerte, ip, detail):
    timestamp = datetime.now().strftime("%H:%M:%S")
    msg = f"[{timestamp}] ALERTE {type_alerte} depuis {ip} - {detail}"
    print(msg)
    alertes.append({
        "timestamp": timestamp,
        "type": type_alerte,
        "ip": ip,
        "detail": detail
    })
    alerter(f"ALERTE {type_alerte}\nIP : {ip}\nDetail : {detail}\nHeure : {timestamp}")

def analyser_paquet(paquet):
    if not paquet.haslayer(IP) or not paquet.haslayer(TCP):
        return

    ip_source = paquet[IP].src
    port_dest = paquet[TCP].dport
    flags = paquet[TCP].flags
    now = time.time()

    if flags == "S":
        connexions[ip_source].append(now)
        connexions[ip_source] = [
            t for t in connexions[ip_source]
            if now - t < FENETRE_BRUTE_FORCE
        ]

        if len(connexions[ip_source]) >= SEUIL_BRUTE_FORCE:
            detail = f"{len(connexions[ip_source])} connexions en {FENETRE_BRUTE_FORCE}s"
            log_alerte("BRUTE FORCE", ip_source, detail)
            envoyer_dashboard(
                ip_source, "BRUTE_FORCE",
                len(connexions[ip_source]),
                len(ports_scanes.get(ip_source, set()))
            )
            connexions[ip_source] = []

    ports_scanes[ip_source].add(port_dest)

    if len(ports_scanes[ip_source]) >= SEUIL_PORT_SCAN:
        detail = f"{len(ports_scanes[ip_source])} ports scannes"
        log_alerte("PORT SCAN", ip_source, detail)
        envoyer_dashboard(
            ip_source, "PORT_SCAN",
            len(connexions.get(ip_source, [])),
            len(ports_scanes[ip_source])
        )
        ports_scanes[ip_source] = set()

def afficher_stats():
    print(f"\n--- Stats IDS ----")
    print(f"Alertes declenchees : {len(alertes)}")
    for a in alertes[-5:]:
        print(f"  [{a['timestamp']}] {a['type']} - {a['ip']} - {a['detail']}")

def lancer_ids(interface=None, duree=60):
    print(f"\n[*] IDS demarre - surveillance pendant {duree} secondes")
    print(f"[*] Seuil brute force : {SEUIL_BRUTE_FORCE} connexions / {FENETRE_BRUTE_FORCE}s")
    print(f"[*] Seuil port scan   : {SEUIL_PORT_SCAN} ports / {FENETRE_PORT_SCAN}s")
    print("[*] En attente de trafic...\n")

    try:
        sniff(
            iface=interface,
            prn=analyser_paquet,
            timeout=duree,
            store=False
        )
    except PermissionError:
        print("[-] Permission refusee - relance avec sudo : sudo python3 ids.py")
    except Exception as e:
        print(f"[-] Erreur : {e}")

    afficher_stats()

if __name__ == "__main__":
    lancer_ids(duree=60)