#!/usr/bin/env python3
"""
reenvio_scapy.py

Implementacao de referencia da reconstrucao e do reenvio das amostras
adversariais como pacotes Modbus TCP validos, reproduzindo o metodo descrito no
artigo do TCC.

Le um CSV de amostras ja reconstruidas no espaco original (valores inteiros),
com as colunas:
    function_code, starting_address, quantity_value, inter_arrival_time
O campo inter_arrival_time esta em milissegundos. A reconstrucao (desfazer a
normalizacao Min-Max, aplicar expm1 em quantity_value e inter_arrival_time e
arredondar para inteiro) e feita no notebook; aqui as amostras ja chegam
prontas.

Cada amostra e enviada ao servidor Modbus real sobre uma conexao TCP, na porta
502, respeitando o intervalo entre requisicoes. A captura do trafego e feita em
paralelo pelo Wireshark na maquina de captura.

Observacoes:
- Os pacotes de escrita (0x0F e 0x10) sao reenviados com valor nulo no campo de
  dados, conforme a limitacao registrada no trabalho.
- A construcao segue a especificacao Modbus TCP. No pipeline original a
  biblioteca Scapy foi usada na manipulacao dos frames; aqui a conexao e uma
  sessao TCP comum, para garantir as respostas do servidor. Ajuste ao seu
  sender, se necessario.

Uso:
    python3 reenvio_scapy.py <IP_Servidor_Modbus> amostras_reconstruidas.csv

Requer apenas a biblioteca padrao do Python.
"""
import csv
import socket
import struct
import sys
import time

PORTA_MODBUS = 502
UNIT_ID = 1


def monta_pdu(function_code, starting_address, quantity_value):
    """Monta a PDU Modbus (sem o cabecalho MBAP) para o function code informado."""
    fc = function_code
    addr = starting_address & 0xFFFF
    qv = quantity_value & 0xFFFF

    if fc in (1, 2, 3, 4):           # leituras: endereco + quantidade
        return struct.pack(">BHH", fc, addr, qv)
    if fc == 5:                      # escrita de bobina unica: 0xFF00 ligada, 0x0000 desligada
        valor = 0xFF00 if qv else 0x0000
        return struct.pack(">BHH", fc, addr, valor)
    if fc == 6:                      # escrita de registrador unico: endereco + valor
        return struct.pack(">BHH", fc, addr, qv)
    if fc == 15:                     # escrita multipla de bobinas: dados nulos
        n_bytes = (qv + 7) // 8
        return struct.pack(">BHHB", fc, addr, qv, n_bytes) + bytes(n_bytes)
    if fc == 16:                     # escrita multipla de registradores: dados nulos
        n_bytes = qv * 2
        return struct.pack(">BHHB", fc, addr, qv, n_bytes) + bytes(n_bytes)
    raise ValueError(f"Function code nao suportado: {fc}")


def monta_frame(transaction_id, pdu):
    """Adiciona o cabecalho MBAP a PDU, formando o frame Modbus TCP completo."""
    length = len(pdu) + 1  # unit id (1) + pdu
    mbap = struct.pack(">HHHB", transaction_id, 0, length, UNIT_ID)
    return mbap + pdu


def main():
    if len(sys.argv) < 3:
        sys.exit("Uso: python3 reenvio_scapy.py <IP_Servidor> <amostras.csv>")
    host, caminho_csv = sys.argv[1], sys.argv[2]

    with open(caminho_csv, newline="") as arq:
        amostras = list(csv.DictReader(arq))

    sock = socket.create_connection((host, PORTA_MODBUS), timeout=5)
    enviados, respostas = 0, 0
    try:
        for i, linha in enumerate(amostras):
            fc = int(float(linha["function_code"]))
            addr = int(float(linha["starting_address"]))
            qv = int(float(linha["quantity_value"]))
            inter_ms = float(linha["inter_arrival_time"])

            # respeita o intervalo entre requisicoes (nao aplica antes da primeira)
            if i > 0:
                time.sleep(max(inter_ms, 0.0) / 1000.0)

            frame = monta_frame((i + 1) & 0xFFFF, monta_pdu(fc, addr, qv))
            sock.sendall(frame)
            enviados += 1

            try:
                resposta = sock.recv(512)
                if resposta:
                    respostas += 1
            except socket.timeout:
                pass

            print(f"[{i + 1}/{len(amostras)}] fc={fc} addr={addr} "
                  f"qtd/valor={qv} intervalo={inter_ms:.3f} ms")
    finally:
        sock.close()

    print(f"Fim. Requisicoes enviadas: {enviados} | "
          f"respostas recebidas: {respostas}.")


if __name__ == "__main__":
    main()
