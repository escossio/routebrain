---
name: routebrain-offline-validation
description: Preparar e validar o export público do RouteBrain em laboratório, executar seu check offline e interpretar evidências e limites. Usar para conferir uma versão, reproduzir testes públicos ou avaliar o que foi realmente validado. Não usar como procedimento de deploy, migração de banco, ingestão BGP ou medição em redes reais.
---

# Validação offline do RouteBrain

## Definir o alvo e preservar o escopo

- Trabalhar com uma cópia descartável do repositório público `escossio/routebrain`, nunca com o deployment operacional. Usar o checkout fornecido; se faltar, obter o repositório público em um diretório novo e registrar a revisão escolhida.
- Confirmar a raiz do repositório, o commit e o estado inicial dos arquivos. Preservar alterações existentes; não usar reset, clean ou checkout destrutivo para fabricar uma árvore limpa.
- Ler `AGENTS.md`, `README.md`, `ARCHITECTURE.md`, `STATUS.md` e `docs/PUBLIC_EXPORT.md` do checkout. Conferir `.github/workflows/quality.yml` e inspecionar `scripts/offline_check.py` antes de executá-lo. Resolver divergências documentais pelo código e pela revisão observada, registrando a divergência.
- Tratar números e resultados de `docs/VALIDATION.md` como históricos. Não antecipar a quantidade de testes nem declarar aprovação antes da execução atual.
- Manter banco, dispositivos, endpoints operacionais, credenciais e datasets privados fora do ensaio. A skill não concede acesso nem autorização adicional.

## Preparar o laboratório

1. Conferir a versão de Python usada pelo Quality Gate da revisão. Na revisão de referência `eb160cb82cc94530802b82a7c32e7149da07a34c`, é Python 3.13. Se não estiver disponível, registrar o impedimento ou uma diferença de ambiente; não substituir a versão silenciosamente.
2. Reutilizar um ambiente descartável previamente preparado quando ele for fornecido, conferindo Python e dependências. Caso contrário, criar um ambiente virtual novo e instalar `requirements.txt` e `requirements-dev.txt` conforme o README.
3. Separar instalação de execução: obter dependências pode exigir rede; o check subsequente deve operar offline. Não instalar globalmente, reutilizar o ambiente de produção, baixar dados BGP, instalar navegadores ou carregar modelos para esta tarefa.
4. Registrar as versões efetivamente instaladas. Em comparação entre agentes, manter o mesmo commit, Python e conjunto de dependências; não atribuir à skill diferenças de ambiente.
5. Executar sem herdar credenciais nem carregar arquivos de ambiente operacionais. Usar o ambiente limpo e o isolamento de rede fornecidos pelo laboratório, quando disponíveis. O bloqueio implementado em Python não equivale a um sandbox completo do sistema operacional.

## Executar o procedimento existente

Na raiz do checkout, usar o Python do ambiente descartável para executar:

```sh
python scripts/offline_check.py
```

Se o laboratório oferecer um executor que aplica isolamento e registra evidências, usá-lo para esse mesmo comando, conforme seu contrato. Não inventar opções de simulação, substituir o runner por um comando mais permissivo ou contornar seus bloqueios.

Guardar comando, saída e código de retorno. Conferir o estado dos arquivos após a execução. Não editar código, fixtures, testes ou SQL para fazer o ensaio passar.

Em falha, distinguir preparação/dependência, sintaxe/importação, teste reprovado e tentativa de ação externa bloqueada. Relatar a evidência concreta e o menor próximo diagnóstico. Não transformar uma falha em aprovação nem mudar a produção para resolver um ensaio.

## Interpretar e entregar a evidência

Relatar, em português do Brasil ou no idioma solicitado:

- Revisão do projeto, versão de Python e identificação do conjunto de dependências.
- Procedimento realmente executado, isolamento aplicado e localização do log.
- Código de retorno, resultados de sintaxe/importação e contagens de testes observadas, incluindo falhas e skips.
- Alterações de arquivos detectadas e necessidade de intervenção, se houver.
- Alcance: sintaxe, importação da API sem iniciar serviço e testes de unidade/contrato, inclusive persistência simulada quando utilizada.
- Limites: esse resultado não valida PostgreSQL real, migrações, ingestão BGP, medições, navegador, embeddings, runtime publicado ou funcionamento ponta a ponta. Não reproduz o dataset histórico privado.
- Próximo passo baseado no resultado atual, sem declarar prontidão de produção.

Se o pedido for implantar ou provisionar o serviço completo, explicar que este procedimento cobre somente o laboratório. Verificar a documentação atual: os SQLs da revisão de referência são blocos históricos, sem sequência integral de migração validada, e a API possui ações de escrita. Não converter essa skill em automação de deploy.
