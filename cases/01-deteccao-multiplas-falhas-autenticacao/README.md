# Caso 01 --- Detecção de múltiplas falhas de autenticação com Wazuh

## 1. Visão geral

Este caso documenta a implementação e validação de uma detecção de
múltiplas falhas de autenticação em um endpoint Windows, utilizando o
Wazuh.

O cenário simula tentativas controladas de autenticação com credenciais
incorretas. O objetivo é identificar padrões que podem ser compatíveis
com password guessing e demonstrar um fluxo inicial de investigação de
SOC N1.

> **Escopo:** exercício educacional realizado exclusivamente em ambiente
> próprio e controlado. A ocorrência de múltiplas falhas, isoladamente,
> não comprova um ataque de força bruta.

## 2. Objetivo

Detectar três ou mais falhas de autenticação associadas à mesma
combinação de:

-   Endpoint monitorado;
-   Conta de usuário;
-   Endereço IP de origem;

dentro de uma janela de 30 minutos.

A consulta foi configurada para não depender de uma conta específica.

## 3. Ambiente

  Componente                       Configuração
  -------------------------------- --------------------------------
  Virtualização                    Oracle VirtualBox
  Servidor SIEM                    Ubuntu Server 24.04 LTS
  Plataforma SIEM                  Wazuh 5.0.0
  Endpoint                         Windows 11
  Agente                           Wazuh Agent 5.0.0
  Telemetria adicional             Sysmon
  Evento principal                 Windows Security Event ID 4625
  Índice consultado pelo monitor   `wazuh-findings-v5-*`

## 4. Evento monitorado

O Event ID **4625** representa uma tentativa de logon que falhou no
Windows.

No Wazuh, os eventos relevantes foram identificados com os campos:

-   `event.code`: `4625`
-   `event.dataset`: `security`
-   `event.action`: `authentication-failure`
-   `user.target.name`: conta de destino
-   `source.ip`: endereço de origem

## 5. Regra e monitor

Foi utilizada uma regra do Wazuh Ruleset Management para identificar
falhas de autenticação (Security Event 4625).

Em seguida, foi criado um monitor do tipo **Per bucket monitor** com os
seguintes parâmetros:

  Parâmetro               Configuração
  ----------------------- ------------------------------
  Nome                    SOC - Multiple Failed Logons
  Frequência              A cada 1 minuto
  Janela de análise       30 minutos
  Condição do trigger     3 ou mais eventos
  Severidade do trigger   High (2)
  Índice                  `wazuh-findings-v5-*`
  Agrupamento             Agente, conta e IP de origem

A consulta agrupa os eventos pelos campos `wazuh.agent.name`,
`user.target.name` e `source.ip`. O trigger é acionado quando a contagem
de documentos do bucket é igual ou superior a três.

## 6. Simulação controlada

Foram utilizadas duas contas locais de teste no Windows:

-   `soc_teste`
-   `soc_validacao`

Para cada conta, foram geradas três tentativas controladas de
autenticação com uma senha incorreta, usando o recurso de conexão IPC\$
local.

As tentativas produziram eventos 4625, que foram recebidos pelo Wazuh.

## 7. Evidências e resultados

### Teste 1 --- `soc_teste`

  Campo                  Resultado
  ---------------------- -----------------------
  Agente                 `WINDOWS-ENDPOINT-01`
  Conta                  `soc_teste`
  IP de origem           `::1`
  Quantidade no bucket   3
  Resultado              Detectado no Preview

### Teste 2 --- `soc_validacao`

Consulta utilizada no Discover:

``` text
event.code: "4625" AND user.target.name: "soc_validacao"
```

Foram encontrados três eventos.

Resultado do **Preview condition response**:

``` json
[
  {
    "doc_count": 3,
    "key": {
      "agent": "WINDOWS-ENDPOINT-01",
      "account": "soc_validacao",
      "source_ip": "::1"
    }
  }
]
```

  Campo                  Resultado
  ---------------------- -----------------------
  Agente                 `WINDOWS-ENDPOINT-01`
  Conta                  `soc_validacao`
  IP de origem           `::1`
  Quantidade no bucket   3
  Resultado              Detectado no Preview

**Validação importante:** o segundo teste foi realizado sem adicionar um
filtro específico para `soc_validacao` na consulta do monitor. Isso
demonstrou que o agrupamento funciona para contas diferentes.

## 8. Consultas úteis no Discover

Localizar falhas de autenticação da conta de validação:

``` text
event.code: "4625" AND user.target.name: "soc_validacao"
```

Filtrar falhas de autenticação pela ação normalizada:

``` text
event.action: "authentication-failure" AND user.target.name: "soc_validacao"
```

Consultar falhas de autenticação de forma geral:

``` text
event.action: "authentication-failure"
```

## 9. Interpretação como SOC N1

Múltiplas falhas de autenticação podem indicar password guessing, mas
também podem resultar de senha digitada incorretamente, credenciais
antigas ou aplicações com configurações desatualizadas.

Em uma investigação inicial, o analista deve:

1.  Identificar a conta e o endpoint envolvidos.
2.  Verificar o IP de origem e se ele é esperado para aquele ambiente.
3.  Analisar os horários e a distribuição das tentativas.
4.  Procurar autenticações bem-sucedidas próximas às falhas.
5.  Correlacionar com outros eventos relevantes.
6.  Registrar evidências e encaminhar conforme o procedimento de
    resposta a incidentes.

No laboratório, o endereço `::1` corresponde ao loopback IPv6 local.
Portanto, esta simulação não representa uma origem externa.

## 10. Limitações conhecidas

-   O teste foi realizado em um único endpoint Windows.
-   As tentativas foram geradas localmente e apareceram com origem
    `::1`.
-   O limiar de três falhas em 30 minutos é um parâmetro didático, não
    uma política universal.
-   O Preview confirmou os buckets e suas contagens. A apresentação
    individual dos campos no resumo visual do alerta não foi validada.
-   A notificação externa ainda não foi configurada.
-   Não foi demonstrado comprometimento de conta; o exercício validou a
    detecção de falhas repetidas.

## 11. Conclusão

A detecção foi implementada e validada em ambiente controlado com duas
contas distintas. O monitor agrupou corretamente os eventos por
endpoint, conta e IP de origem, identificando três falhas para cada
conta sem exigir uma consulta específica por usuário.

O exercício praticou coleta e análise de eventos Windows, investigação
no Discover, configuração de regras e monitores no Wazuh e interpretação
inicial de alertas.

**Status:** detecção de múltiplas falhas de autenticação validada em
laboratório.

------------------------------------------------------------------------

*Projeto educacional de Blue Team e desenvolvimento de habilidades
práticas para SOC Analyst N1.*
