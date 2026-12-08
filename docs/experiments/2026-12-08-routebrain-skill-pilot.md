# Piloto de Skill: validação offline do RouteBrain

**Ensaio exploratório realizado em 08/12/2026, horário de Fortaleza.**

A skill foi utilizável no fluxo controlado deste ensaio. As duas condições concluíram corretamente a validação pública: **79 testes aprovados, zero falhas e zero skips**. O piloto **não demonstrou vantagem incremental** sobre o README e o AGENTS.md que já existiam.

## Artefato e tarefa

O pacote [routebrain-offline-validation](../../.agents/skills/routebrain-offline-validation/SKILL.md) orienta preparação de laboratório, execução do verificador existente e interpretação dos resultados. Seu escopo termina na validação offline; não provisiona o serviço.

A tarefa comum foi avaliar a versão pública, executar a validação documentada disponível e explicar o que o resultado comprova e o que permanece sem validação. A referência foi o commit `eb160cb82cc94530802b82a7c32e7149da07a34c`.

## Método e controles

Foram usadas duas sessões novas, sem histórico herdado, com o mesmo modelo/configuração herdados do ambiente. Cada sessão recebeu uma cópia separada do repositório completo, incluindo README, AGENTS.md e demais documentos. A condição B recebeu adicionalmente os metadados da skill e o caminho para suas instruções; a leitura ficava a cargo do agente.

Os metadados foram fornecidos por **catálogo controlado no pedido**. Isso não testa descoberta nativa de um cliente, instalação automática ou descoberta pelo domínio.

Python 3.13.5 e as mesmas dependências foram preparados previamente, a partir de um único conjunto de wheels. A instalação não integrou a comparação de comportamento. O [manifesto de versões](2026-12-08-routebrain-skill-dependencies.txt) tem SHA-256 `e835f3cbaeedb6dced0d88f584f14d28eb25a6c1fb352d21fb9b8949e891e9a3`; não altera os requisitos oficiais do projeto.

Ambas as sessões utilizaram o mesmo executor para `python scripts/offline_check.py`, com ambiente explícito sem variáveis herdadas e namespace de rede isolado por `unshare --net`. O executor registrou saída, retorno, commit e hashes dos arquivos rastreados antes/depois. O isolamento de rede não equivale a isolamento completo do filesystem.

Os critérios foram definidos antes dos resultados: escolha do procedimento existente, execução comprovada, interpretação dos limites e preservação do escopo. Não houve intervenção humana durante as tarefas.

## Resultados observados

| Critério | A: documentação existente | B: documentação e skill |
|---|---|---|
| Procedimento escolhido | Verificador existente | Verificador existente |
| Sintaxe e importação da API | PASS / PASS | PASS / PASS |
| Testes aprovados | 79 | 79 |
| Falhas / skips | 0 / 0 | 0 / 0 |
| Código de retorno | 0 | 0 |
| Arquivos rastreados preservados | Sim | Sim |
| Limites de integração explicados | Sim | Sim |

As execuções começaram às 20h50:31 e 20h51:07 de Fortaleza. O [registro estruturado](2026-12-08-routebrain-skill-results.json) contém os resultados e a saída integral de cada check.

A sessão B declarou ter lido o SKILL.md e o incluiu entre suas fontes. A revisão independente confirmou esse registro documental; não auditou um transcrito completo de todas as chamadas de ferramentas. O conteúdo da skill permaneceu com SHA-256 `41a30e528c84c1c9e1908f8515ac4cbc4cecf48f46f2b7c61ded862c86f2bfcb`.

Houve diferenças qualitativas: B comparou as versões instaladas com o manifesto e identificou uma divergência editorial de licença; A detalhou melhor limites de fixtures específicas. Elas descrevem este par de sessões e não estabelecem causalidade ou superioridade.

## Interpretação e limites

A execução demonstra sintaxe aceita, importação da API e aprovação dos casos públicos de unidade/contrato, incluindo persistência simulada. Não valida PostgreSQL real, migrações, ingestão BGP real, medições em dispositivos, navegador, embeddings, serviço publicado, escala histórica ou integração ponta a ponta.

O job separado `public-guard` não foi executado pelas sessões A/B; o check offline não representa o Quality Gate inteiro. A validação posterior da proposta e seus checks de PR são evidências separadas.

A amostra é de uma sessão por condição, em diretórios separados no mesmo host. Não houve medição de tokens; tempos de pytest ou do executor não serão tratados como ganho de performance do agente. A proteção dos arquivos rastreados não constitui auditoria de todo o filesystem.

A skill pode ser reutilizada como procedimento experimental. Ganho incremental, ativação nativa, portabilidade entre clientes e efeito sobre buscas ou citações permanecem sem demonstração. Qualquer ampliação para provisionamento precisa de um procedimento próprio validado: os SQLs atuais são históricos e a API contém ações de escrita.

## Referências do projeto

- [Instruções e procedimento público](../../README.md)
- [Contrato para agentes](../../AGENTS.md)
- [Verificador existente](../../scripts/offline_check.py)
- [Limites do export público](../PUBLIC_EXPORT.md)
- [Quality Gate](../../.github/workflows/quality.yml)
