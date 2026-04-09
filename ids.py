import time
from collections import defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP

# Seuils de détection
SEUIL_BRUTE_FORCE = 10  # connexions en moins de
FENETRE_BRUTE_FORCE = 5  # secondes
SEUIL_PORT_SCAN = 15     # ports différents en moins de
FENETRE_PORT_SCAN = 10   # secondes

# Stockage des connexions
connexions = defaultdict(list)   # ip -> [timestamps]
ports_scanes = defaultdict(set)  # ip -> {ports}
alertes = []

def log_alerte(type_alerte, ip, detail):
    timestamp = datetime.now().strftime("%H:%M:%S")
    msg = f"[{timestamp}] ⚠️  {type_alerte} détecté depuis {ip} — {detail}"
    print(msg)
    alertes.append({
        "timestamp": timestamp,
        "type": type_alerte,
        "ip": ip,
        "detail": detail
    })

def analyser_paquet(paquet):
    if not paquet.haslayer(IP) or not paquet.haslayer(TCP):
        return

    ip_source = paquet[IP].src
    port_dest = paquet[TCP].dport
    flags = paquet[TCP].flags
    now = time.time()

    # Détection brute force : beaucoup de SYN depuis la même IP
    if flags == "S":  # SYN flag
        connexions[ip_source].append(now)
        # Garder seulement les connexions dans la fenêtre de temps
        connexions[ip_source] = [
            t for t in connexions[ip_source]
            if now - t < FENETRE_BRUTE_FORCE
        ]

        if len(connexions[ip_source]) >= SEUIL_BRUTE_FORCE:
            log_alerte(
                "BRUTE FORCE",
                ip_source,
                f"{len(connexions[ip_source])} connexions en {FENETRE_BRUTE_FORCE}s"
            )
            connexions[ip_source] = []  # reset pour éviter le spam

    # Détection port scan : beaucoup de ports différents depuis la même IP
    ports_scanes[ip_source].add(port_dest)

    if len(ports_scanes[ip_source]) >= SEUIL_PORT_SCAN:
        log_alerte(
            "PORT SCAN",
            ip_source,
            f"{len(ports_scanes[ip_source])} ports scannés"
        )
        ports_scanes[ip_source] = set()  # reset

def afficher_stats():
    print(f"\n--- Stats IDS ---")
    print(f"Alertes déclenchées : {len(alertes)}")
    for a in alertes[-5:]:  # dernières 5 alertes
        print(f"  [{a['timestamp']}] {a['type']} — {a['ip']} — {a['detail']}")

def lancer_ids(interface=None, duree=60):
    print(f"\n[*] IDS démarré — surveillance pendant {duree} secondes")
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
        print("[-] Permission refusée — relance avec sudo : sudo python3 ids.py")
    except Exception as e:
        print(f"[-] Erreur : {e}")

    afficher_stats()

if __name__ == "__main__":
    lancer_ids(duree=60)