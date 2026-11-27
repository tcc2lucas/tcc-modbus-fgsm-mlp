"""
Estação de engenharia (tráfego legítimo com escritas múltiplas).

Simula uma estação de engenharia autorizada que, de tempos em tempos, regrava
os valores normais de operação da planta usando as funções de escrita múltipla
do Modbus:
    0x0F (Write Multiple Coils)      -> bobina 4 = ligada (bomba de enchimento)
    0x10 (Write Multiple Registers)  -> holding register 0 = 40000 (setpoint)

Os valores escritos são sempre os de operação normal, então o processo
simulado não é alterado.

Uso:
    pip install pymodbus
    python3 estacao_engenharia.py <IP_Servidor_Modbus_TCP> [duracao_min]

Exemplo (60 minutos):
    python3 estacao_engenharia.py 192.168.2.151 60

Gera o arquivo log_estacao_engenharia.csv com o horário de cada escrita.
"""
import csv
import random
import sys
import time
from datetime import datetime

from pymodbus.client import ModbusTcpClient

PORTA = 502
COIL_BOMBA = 4          # offset da COIL_ALVO no ScadaBR
REG_SETPOINT = 0        # offset do HR_ALVO no ScadaBR
SETPOINT_NORMAL = 40000
INTERVALO_MIN_S = 5    # intervalo entre escritas, sorteado nesta faixa
INTERVALO_MAX_S = 15


def main():
    host = sys.argv[1]
    duracao_s = float(sys.argv[2]) * 60 if len(sys.argv) > 2 else 3600
    fim = time.time() + duracao_s

    cliente = ModbusTcpClient(host, port=PORTA)  # conexão persistente
    if not cliente.connect():
        sys.exit(f"Não foi possível conectar em {host}:{PORTA}")

    with open("log_estacao_engenharia.csv", "w", newline="") as arq:
        log = csv.writer(arq)
        log.writerow(["horario", "function_code", "endereco", "valor", "resultado"])
        contagem = {"0x0F": 0, "0x10": 0}
        try:
            while time.time() < fim:
                if not cliente.connected:
                    cliente.connect()
                if random.random() < 0.5:
                    resp = cliente.write_coils(COIL_BOMBA, [True])
                    fc, end, valor = "0x0F", COIL_BOMBA, "ligada"
                else:
                    resp = cliente.write_registers(REG_SETPOINT, [SETPOINT_NORMAL])
                    fc, end, valor = "0x10", REG_SETPOINT, SETPOINT_NORMAL
                ok = "ok" if not resp.isError() else f"erro: {resp}"
                contagem[fc] += 1
                agora = datetime.now().strftime("%H:%M:%S")
                log.writerow([agora, fc, end, valor, ok])
                arq.flush()
                print(f"{agora} {fc} endereço {end} = {valor} ({ok}) | total {contagem}")
                time.sleep(random.uniform(INTERVALO_MIN_S, INTERVALO_MAX_S))
        except KeyboardInterrupt:
            print("Interrompido pelo usuário.")
        finally:
            cliente.close()
    print(f"Fim. Escritas realizadas: {contagem}")


if __name__ == "__main__":
    main()
