#!/usr/bin/env python3
"""
extracao_features.py

Implementacao de referencia da extracao de features a partir de uma captura
Modbus TCP (.pcap/.pcapng), reproduzindo o metodo descrito no artigo do TCC.
Gera um CSV com o mesmo esquema de colunas usado no treino e no teste:

    function_code, starting_address, quantity_value, inter_arrival_time, classe

Observacoes importantes:
- Este script reproduz o procedimento descrito. Revise e ajuste os enderecos
  IP de origem (IP_ATACANTE / IPS_LEGITIMOS) e o caminho da captura ao seu
  ambiente antes de usar.
- Apenas as REQUISICOES (pacotes com destino a porta 502 do servidor) viram
  amostras; as respostas do servidor sao ignoradas.
- O valor escrito no payload (conteudo dos registradores/bobinas) nao e usado
  como feature, conforme o escopo centrado em metadados do trabalho. O campo
  quantity_value guarda a quantidade (leituras e escritas multiplas) ou o valor
  (escritas simples), sempre os dois bytes seguintes ao endereco.
- O intervalo entre requisicoes e medido por origem; o primeiro pacote de cada
  origem e descartado por nao ter pacote anterior.

Uso:
    pip install scapy
    python3 extracao_features.py captura_final_v3.pcapng features.csv
"""
import csv
import sys

from scapy.all import IP, Raw, TCP, rdpcap

PORTA_MODBUS = 502

# IPs de origem usados para rotular cada requisicao.
# AJUSTE para os IPs reais do seu ambiente.
IP_ATACANTE = {"192.168.2.200"}                    # Kali / MATRIX -> classe 1
IPS_LEGITIMOS = {"192.168.2.50", "192.168.2.60"}   # ScadaBR, estacao -> classe 0

# Function codes mantidos: leitura (1-4), escrita simples (5-6), escrita
# multipla (15-16).
FCS_VALIDOS = {1, 2, 3, 4, 5, 6, 15, 16}


def classe_por_origem(ip_origem):
    """Rotula a amostra pelo IP de origem (0 = legitimo, 1 = ataque)."""
    if ip_origem in IP_ATACANTE:
        return 1
    if ip_origem in IPS_LEGITIMOS:
        return 0
    return None  # origem desconhecida: amostra descartada


def extrai_campos(payload):
    """Extrai function_code, starting_address e quantity_value da PDU Modbus.

    Estrutura do pacote Modbus TCP (requisicao):
        MBAP (7 bytes): Transaction ID (2) | Protocol ID (2) | Length (2) | Unit ID (1)
        PDU: Function Code (1) | Starting Address (2) | Quantity/Value (2) | ...

    Para todos os function codes usados, o endereco fica nos bytes [8:10] e o
    campo de quantidade/valor nos bytes [10:12] a partir do inicio da MBAP.
    """
    if len(payload) < 12:
        return None
    function_code = payload[7]
    if function_code not in FCS_VALIDOS:
        return None
    starting_address = int.from_bytes(payload[8:10], "big")
    quantity_value = int.from_bytes(payload[10:12], "big")
    return function_code, starting_address, quantity_value


def main():
    if len(sys.argv) < 3:
        sys.exit("Uso: python3 extracao_features.py <captura.pcapng> <saida.csv>")
    caminho_pcap, caminho_csv = sys.argv[1], sys.argv[2]

    pacotes = rdpcap(caminho_pcap)
    ultimo_tempo = {}  # ultimo timestamp visto por IP de origem
    linhas = []

    for pkt in pacotes:
        if not (IP in pkt and TCP in pkt and Raw in pkt):
            continue
        # apenas requisicoes: destino e a porta do servidor Modbus
        if pkt[TCP].dport != PORTA_MODBUS:
            continue

        ip_origem = pkt[IP].src
        classe = classe_por_origem(ip_origem)
        if classe is None:
            continue

        campos = extrai_campos(bytes(pkt[Raw].load))
        if campos is None:
            continue
        function_code, starting_address, quantity_value = campos

        tempo = float(pkt.time)
        if ip_origem in ultimo_tempo:
            inter_arrival_ms = (tempo - ultimo_tempo[ip_origem]) * 1000.0
        else:
            inter_arrival_ms = None  # primeiro pacote da origem
        ultimo_tempo[ip_origem] = tempo

        if inter_arrival_ms is None:
            continue  # descarta o primeiro pacote de cada origem

        linhas.append([
            function_code,
            starting_address,
            quantity_value,
            round(inter_arrival_ms, 6),
            classe,
        ])

    with open(caminho_csv, "w", newline="") as arq:
        escritor = csv.writer(arq)
        escritor.writerow([
            "function_code", "starting_address", "quantity_value",
            "inter_arrival_time", "classe",
        ])
        escritor.writerows(linhas)

    total = len(linhas)
    ataques = sum(1 for linha in linhas if linha[4] == 1)
    print(f"{total} amostras extraidas "
          f"({ataques} de ataque, {total - ataques} legitimas).")
    print(f"CSV salvo em: {caminho_csv}")


if __name__ == "__main__":
    main()
