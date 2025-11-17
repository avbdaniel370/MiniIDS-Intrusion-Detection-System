import json
import time
from datetime import datetime

def load_rules(path="rules.json"):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open("../logs/system.log", "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] {message}\n")
    print(message)

def analyze_packet(packet, rules):
    for rule in rules:
        if rule["pattern"].lower() in packet.lower():
            log_event(f"ALERTA [{rule['id']}] - {rule['description']} | Paquete: {packet}")
            return True
    return False

def packet_stream():
    while True:
        packet = input("Ingrese un paquete simulado (o 'exit' para salir): ")
        if packet.lower() == "exit":
            break
        yield packet

def main():
    print("🛡️ MiniIDS — Sistema de Detección de Intrusos (Simulado)")
    print("Cargando reglas...")

    rules = load_rules("rules.json")

    print(f"{len(rules)} reglas cargadas.\n")

    for packet in packet_stream():
        analyze_packet(packet, rules)

if __name__ == "__main__":
    main()
