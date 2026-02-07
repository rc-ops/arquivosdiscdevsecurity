# Documentação do Scanner Web

## 1. Introdução

Este documento apresenta a arquitetura e o fluxo de execução do scanner de vulnerabilidades web desenvolvido como trabalho final da disciplina de Desenvolvimento para Web Security ministrada pelo professor HUmberto. A ferramenta une, conforme solicitado, scanners personalizados de XSS (Cross-Site Scripting) e SQL Injection com a ferramenta sqlmap para automarizar a descoberta de vulnerabilidades em aplicações web.

---

## 2. Arquitetura da Solução

### 2.1 Visão Geral

A arquitetura do scanner é composta por cinco módulos:

```
┌─────────────────────────────────────────────────────────────┐
│                    scanner.py (Main)                        │
├─────────────────────────────────────────────────────────────┤
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐ │
│  │  Crawler  │  │  XSS      │  │  SQLi     │  │  Sqlmap   │ │
│  │           │  │ Scanner   │  │ Scanner   │  │ Integrator│ │
│  └─────┬─────┘  └─────┬─────┘  └─────┬─────┘  └─────┬─────┘ │
│        │              │              │              │       │
│        └──────────────┴──────────────┴──────────────┘       │
│                         │                                   │
│                 ┌───────▼──────┐                            │
│                 │   Report     │                            │
│                 │  Generator   │                            │
│                 └──────────────┘                            │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 Descrição dos Módulos

#### 2.2.1 Módulo de Crawler (Linhas 47-86)

É o módulo responsável pela descoberta de endpoints no alvo. Utiliza as bibliotecas requests para realizar requisições HTTP e BeautifulSoup para fazer parsing do HTML extraído.

**Componentes:**
- `crawl(start_url)`: Função principal que executa o algoritmo de crawling
- `is_valid_url()`: Validação de URLs (http/https)
- `is_same_domain()`: Controle de escopo (mesmo domínio)

**Algoritmo:**
1. Inicia com a URL na fila de links a serem visitados
2. Para cada URL da fila:
   - Realiza requisição HTTP GET
   - Adiciona essa URL à lista de URLs descobertas
   - Faz parse do HTML com p BeautifulSoup
   - Extrai todas as tag html (`<a>`)
   - Normaliza URLs relativas para absolutas
   - Filtra por domínio e protocolo válido
   - Adiciona URLs não visitadas à fila

**Controle de Escopo:**
- Mantém conjunto de URLs visitadas (`visited`)
- Mantém lista de URLs pendentes (`to_visit`)
- Garante que cada URL seja processada apenas uma vez

#### 2.2.2 Módulo de Extração de Parâmetros (Linhas 93-103)

Função auxiliar que identifica parâmetros GET em URLs.

```python
def extract_get_parameters(url):
    parsed = urlparse(url)
    params = {}
    if parsed.query:
        for pair in parsed.query.split("&"):
            if "=" in pair:
                key, _ = pair.split("=", 1)
                params[key] = "1"
    return params
```

#### 2.2.3 Módulo de Scanner XSS (Linhas 110-141)

Implementa detecção de XSS refletido através da 1injeção de payloads e da análise de resposta.

**Payloads Utilizados:**
```python
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>"
]
```

**Metodologia:**
1. Extrai parâmetros GET da URL
2. Para cada parâmetro:
   - Para cada payload:
     - Constrói URL com payload injetado
     - Realiza requisição GET
     - Verifica se payload aparece na resposta (reflexão)
3. Registra temuanhos em `results["xss"]`

**Detecção:** Verificação de substring (payload presente no HTML retornado)

#### 2.2.4 Módulo de Scanner SQL Injection (Linhas 148-192)

Implementa detecção de SQL Injection baseada em análise de diferença de resposta.

**Payloads Utilizados:**
```python
SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "' OR 1=1--",
    "' OR '1'='1'--",
    "' OR 1=1#"
]
```

**Metodologia:**
1. Extrai parâmetros GET da URL
2. Realiza requisição base para obter tamanho de resposta normal
3. Para cada parâmetro:
   - Para cada payload:
     - Constrói URL com payload injetado
     - Realiza requisição GET
     - Calcula diferença de tamanho de resposta
4. Se diferença > 50 caracteres: possível vulnerabilidade

**Detecção:** Análise de variação de tamanho de resposta (técnica baseada em time/size)

#### 2.2.5 Módulo de Integração sqlmap (Linhas 195-238)

Orquestra a execução do sqlmap

**Configuração de Execução:**
```python
cmd = [
    "sqlmap",
    "-u", url,
    "--batch",      # Modo não interativo
    "--level=1",    # Nível básico de testes
    "--risk=1",     # Risco básico
    "--timeout=5",
    "--threads=3"
]
```

**Funcionalidades:**
- Invocação via subprocess.Popen()
- Captura de stdout/stderr
- Timeout de 120 segundos por URL
- Tratamento de erros (FileNotFoundError, TimeoutExpired)
- Extração de linhas relevantes da saída

#### 2.2.6 Módulo de Geração de Relatório (Linhas 242-308)

Reune todos os achados em um relatório no formato de texto

**Seções do Relatório:**
1. Cabeçalho (data, URL avaliada)
2. Endpoints encontrados
3. Resultados XSS
4. Resultados SQL Injection
5. Conclusão

**Formato:** Arquivo texto (relatorio_scan.txt)

---

## 3. Fluxo de Execução

### 3.1 Diagrama de Fluxo

```
                    ┌─────────────────────┐
                    │  main() Iniciado    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  Validação URL      │
                    │  (sys.argv[1])      │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  crawl(target_url)  │
                    │  (Descoberta)       │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  scan_xss()         │
                    │  (para cada URL)    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  scan_sqli()        │
                    │  (para cada URL)    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  run_sqlmap()       │
                    │  (para cada URL)    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  generate_report()  │
                    │  (Consolidação)     │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │  Fim                │
                    └─────────────────────┘
```

### 3.2 Sequência de Execução (main)

1. **Linha 316-320**: Validação de argumentos
   - Verifica se foi passada uma URL como argumento
      - Exibe mensagem de uso se inválido

2. **Linha 322**: Extração da URL alvo
   - `target_url = sys.argv[1]`

3. **Linhas 324-328**: Inicialização da estrutura de resultados
   ```python
   results = {
       "xss": [],
       "sqli": [],
       "sqlmap_output": ""
   }
   ```

4. **Linha 337**: Execução do crawler
   - `urls = crawl(target_url)`

5. **Linhas 345-346**: Scanner XSS
   - Itera sobre todos os endpoints descobertos
      - Chama `scan_xss(url, results)` para cada um

6. **Linhas 352-353**: Scanner SQL Injection
   - Itera sobre todos os endpoints descobertos
      - Chama `scan_sqli(url, results)` para cada um

7. **Linhas 359-360**: Integração sqlmap
   - Itera sobre todos os endpoints descobertos
      - Chama `run_sqlmap(url, results)` para cada um

8. **Linha 368**: Geração do relatório final
   - `generate_report(target_url, urls, results)`

---

## 4. Bibliotecas e Dependências

| Biblioteca | Versão Utilizada | Propósito |
|------------|------------------|-----------|
| `sys` | Padrão Python | Argumentos de linha de comando |
| `subprocess` | Padrão Python | Execução do sqlmap |
| `requests` | 2.x+ | Requisições HTTP |
| `beautifulsoup4` | 4.x+ | Parsing HTML do crawler |
| `urllib.parse` | Padrão Python | Manipulação de URLs |
| `datetime` | Padrão Python | Timestamp do relatório |

---

## 5. Tratamento de Erros

### 5.1 Requisições HTTP (Linhas 60-63, 125-127, 171-174)

```python
try:
    response = requests.get(current_url, timeout=TIMEOUT)
except requests.RequestException:
    continue
```

- Timeouts são tratados silenciosamente
- URLs com erro são puladas
- Não interrompem a execução do scanner

### 5.2 Sqlmap (Linhas 230-236)

| Erro | Tratamento |
|------|------------|
| TimeoutExpired (120s) | Encerra processo com pkill |
| FileNotFoundError | Mensagem de sqlmap não instalado |
| Exception genérica | Imprime erro e continua |

---

## 6. Limitações e Considerações

### 6.1 Escopo Limitado
- Apenas parâmetros GET
- Apenas aplicações HTTP/HTTPS
- Crawling superficial (apenas links `<a>`), e restrito ao escopo inicial

### 6.2 Possíveis Falsos Positivos
- XSS: Payload refletido não significa exploração efetiva
- SQLi: Variação de tamanho pode ser por outros motivos
- Recomenda-se verificação manual

### 6.3 Ponto s de melhoria
- Suporte a parâmetros POST
- Detecção de XSS stored
- Fuzzing de parâmetros
- Análise de cabeçalhos de resposta
- Integração com outras ferramentas (nmap, nikto)

---

## 7. Utilização

### 7.1 Instalação de Dependências

```bash
pip install requests beautifulsoup4
apt-get install sqlmap  # ou via git
```

### 7.2 Forma de uso

```bash
python scanner.py <URL>
python scanner.py http://testphp.vulnweb.com
```

### 7.3 Saída

- Relatório impresso no console
- Arquivo `relatorio_scan.txt` gerado
