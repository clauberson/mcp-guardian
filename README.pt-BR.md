# MCP Guardian

![MCP Guardian](assets/banner.svg)

[English](README.md) · **Português (Brasil)** · [Roadmap](docs/ROADMAP.md) · [Arquitetura](docs/ARCHITECTURE.md)

**Estado: fundação experimental, pré-release.** Não constitui garantia de segurança para produção.

Inventário local de segurança e revisão de alterações em configurações MCP de agentes de IA.

## Disponível nesta etapa

Inventariar aliases de servidores em um JSON informado explicitamente com objeto mcpServers. Não emitir valores de ambiente, argumentos ou URLs; nunca conectar ou executar servidores.

## Executar

Python 3.11+; sem dependências externas de runtime.

```sh
git clone https://github.com/clauberson/mcp-guardian.git
cd mcp-guardian
python3 -m mcp_guardian examples/config.json
python3 -m unittest discover -s tests -v
```

Para seleção explícita de formato e ocultação opcional de aliases, consulte [formatos e privacidade](docs/FORMATS_PRIVACY.md).

Para uma demonstração offline reproduzível, execute `python examples/demo_offline.py` e consulte [o guia](docs/DEMO.md). Resultados de políticas offline não representam bloqueio efetivo.

## Limitações

Não descobre capacidades em tempo real, não impõe permissões, não busca clientes automaticamente nem detecta todos os servidores maliciosos. Aliases podem ser sensíveis.

## Desenvolvimento e colaboração

Consulte o [roadmap](docs/ROADMAP.md), as [issues](https://github.com/clauberson/mcp-guardian/issues), a [arquitetura](docs/ARCHITECTURE.md), a [política de segurança](SECURITY.md) e o [guia de contribuição](CONTRIBUTING.md). Utilize sistemas autorizados e exemplos sintéticos. Não publique credenciais nem informações confidenciais.

Licença [Apache-2.0](LICENSE).
