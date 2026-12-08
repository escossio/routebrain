# AGENTS.md — orientações para agentes de desenvolvimento

## Comece pelo contrato atual
- Leia [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [STATUS.md](STATUS.md) e a documentação pertinente antes de propor alterações. O português do Brasil é a referência da documentação principal; mantenha [README.en.md](README.en.md) coerente quando modificar afirmações compartilhadas.
- Este repositório é um export público curado e experimental, não o ambiente operacional privado. Leia [limites do export](docs/PUBLIC_EXPORT.md) e [validação existente](docs/VALIDATION.md).
- Distinga implementação demonstrada, experimentos e direção arquitetural. Não transforme metas do [roadmap](docs/ROADMAP.md) ou das [perguntas operacionais](docs/OPERATOR_QUESTIONS.md) em capacidades certificadas.

## Preservar evidência e limites
- Preserve os registros brutos, o comprimento dos prefixos CIDR, a proveniência e o contexto temporal. Consulte [postmortem CIDR](docs/CIDR32_POSTMORTEM.md) antes de alterar normalização, parsing MRT, materialização ou dados derivados.
- Separe RIB global de referência e materialização semântica orientada pelo uso. Não trate IP como identidade definitiva nem adjacência observada como topologia física comprovada.
- Separe coleta, enriquecimento, promoção de baseline e medições ativas. Não automatize ações que exigem confirmação nem execute medições contra redes ou dispositivos reais sem autorização específica.
- Nunca importe dados operacionais, configurações privadas, credenciais, logs ou dumps. Use fixtures sintéticas e mantenha as fronteiras do export. Não inferir autorização de deploy ou uso de terceiros a partir deste arquivo.

## Validação
- Para preparar um ambiente descartável, siga os comandos do README: instalar `requirements.txt` e `requirements-dev.txt` em um ambiente virtual novo; executar `python scripts/offline_check.py`.
- O Quality Gate usa Python 3.13, verificações de sintaxe, importação da API, testes offline e guarda do export público. Não usar banco ou rede de produção em testes. O runner offline impede conexões externas, acesso ao PostgreSQL e subprocessos; não contorne essas restrições.
- Revise links Markdown e limites de publicação; preserve arquivos e testes existentes. Registre o resultado real dos testes, sem repetir resultados históricos como se fossem atuais.
- Mantenha mudanças pequenas, com evidência, risco e rollback. Antes de publicar, integrar ou implantar código, respeite a autorização correspondente. Este arquivo não amplia permissões.

## Conhecimento de engenharia
Documente incidentes relevantes com contexto, reprodução, evidências, hipóteses, estado da solução e validação. Preserve a cronologia; anonimizar qualquer material destinado à publicação pública. Não atribua causalidade a uma mera correlação.
