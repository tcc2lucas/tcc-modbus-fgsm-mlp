# Análise do uso de Aprendizado de Máquina Adversarial na segurança do Modbus TCP

Repositório de apoio ao Trabalho de Conclusão de Curso de Tecnologia em
Segurança da Informação da Universidade do Vale do Rio dos Sinos (UNISINOS), 2026.

Autor: Lucas Andres Soudheir
Orientador: Prof. Dr. Luciano Ignaczak

## Resumo

O trabalho avalia a segurança de um detector de intrusão baseado em Perceptron
Multicamadas (MLP) para tráfego Modbus TCP, diante de ataques adversariais
gerados pelo Fast Gradient Sign Method (FGSM). As amostras adversariais são
reconstruídas em pacotes Modbus válidos e reenviadas à rede real, para verificar
se a evasão é executável. O repositório reúne os dados, o notebook de treino e
avaliação, os scripts e os arquivos de configuração do ambiente.

## Estrutura do repositório

- `dados/`: conjuntos de treino e teste em CSV.
- `notebook/`: notebook de pré-processamento, treino do MLP, ataque FGSM e avaliação.
- `scripts/`: extração de features do PCAP, reconstrução e reenvio com Scapy, e estação de engenharia.
- `ambiente/`: configuração do servidor Modbus, do ScadaBR e do espelhamento de porta.
- `capturas/`: captura de tráfego usada no experimento.
- `docs/`: versões do ambiente.

## Ambiente

Cinco máquinas virtuais no Proxmox VE 9.2.11, em rede privada isolada:

- Atacante: Kali GNU/Linux Rolling 2026.3, com a ferramenta MATRIX.
- Servidor: Ubuntu Server 26.04.1 LTS, servidor Modbus TCP em contêiner Docker (imagem oitc/modbus-server).
- IHM: Windows 10 Enterprise 1909 com ScadaBR.
- Estação de engenharia: Ubuntu Desktop, operações de escrita legítimas.
- Captura: Ubuntu com Wireshark, via espelhamento de porta (tc mirred).

Processamento, treino e classificação no Kaggle Notebooks (pandas, scikit-learn,
TensorFlow), em CPU, com semente de aleatoriedade fixada em 42.

## Reprodução

1. Extrair as features do PCAP com `scripts/extracao_features.py`, gerando os CSV.
2. Abrir o notebook em `notebook/`, que faz o pré-processamento (log1p, Min-Max,
   one-hot), treina o MLP (arquitetura 11-16-8-2, 346 parâmetros) e avalia a
   referência.
3. Aplicar o FGSM com máscara (apenas os três campos numéricos) nos valores de
   epsilon 0,05, 0,1 e 0,2, reconstruir os pacotes e reenviar com
   `scripts/reenvio_scapy.py`.
4. Avaliar os dois cenários: ataque e treino adversarial.

## Dados

- `dados/treino_modelo.csv`: 400 amostras (300 legítimas, 100 de ataque).
- `dados/teste_modelo.csv`: 160 amostras (80 de cada classe).

Features: Function Code, Starting Address, Quantity/Value e Inter-arrival Time.

## Notebook no Kaggle

Versão executável: [link do Kaggle aqui]

## Observação sobre o uso de IA

Os scripts de apoio foram desenvolvidos com auxílio de ferramentas de
Inteligência Artificial, empregadas como recurso de apoio nos termos da
Declaração de Finalidade Acadêmica da UNISINOS. O conteúdo foi revisado e
validado pelo autor.

## Licença

Código sob licença MIT (ver arquivo LICENSE).
