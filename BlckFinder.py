#!/usr/bin/env python3
"""
sniff.py - Scanner de Parâmetros, Rotas e Endpoints com IA (v7.8.1)
Uso:
  export SNIFF_LLM="google/gemini-3.6-flash"
  export SNIFF_API_KEY="sua_chave"
  python3 sniff.py -u https://alvo.com [--subdomains] [--strict] [--debug]
"""

import os
import sys
import json
import time
import argparse
import re
from urllib.parse import urljoin, urlparse, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import socket

import requests
from bs4 import BeautifulSoup
from tqdm import tqdm
from colorama import init, Fore, Style

init(autoreset=True)

# ==================== BANNER ====================
BANNER = r"""
______ _      _   ______ _           _           
| ___ \ |    | |  |  ___(_)         | |          
| |_/ / | ___| | _| |_   _ _ __   __| | ___ _ __ 
| ___ \ |/ __| |/ /  _| | | '_ \ / _` |/ _ \ '__|
| |_/ / | (__|   <| |   | | | | | (_| |  __/ |   
\____/|_|\___|_|\_\_|   |_|_| |_|\__,_|\___|_|   
                                            
           made by Blck0rder Group
"""

# ==================== CONFIG ====================
SNIFF_LLM = os.getenv("SNIFF_LLM", "openai/gpt-4o-mini")
SNIFF_API_KEY = os.getenv("SNIFF_API_KEY", "")
if not SNIFF_API_KEY:
    print(Fore.RED + "[!] SNIFF_API_KEY não definida. Use: export SNIFF_API_KEY=sua_chave")
    sys.exit(1)

PROVIDER_MAP = {
    "openai": "https://api.openai.com/v1",
    "mistral": "https://api.mistral.ai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "ollama": "http://localhost:11434/v1",
    "google": "https://generativelanguage.googleapis.com/v1",
}

def parse_llm_string(llm_str):
    if llm_str.startswith(("http://", "https://")):
        if "#" in llm_str:
            base, model = llm_str.rsplit("#", 1)
        else:
            if "/" in llm_str:
                parts = llm_str.rsplit("/", 1)
                base = parts[0]
                model = parts[1]
            else:
                base = llm_str
                model = "default"
        return base, model
    if "/" in llm_str:
        provider, model = llm_str.split("/", 1)
        if provider in PROVIDER_MAP:
            return PROVIDER_MAP[provider], model
        else:
            print(Fore.YELLOW + f"[!] Provedor '{provider}' não mapeado. Usando OpenAI como fallback.")
            return "https://api.openai.com/v1", provider + "/" + model
    else:
        return "https://api.openai.com/v1", llm_str

API_BASE, MODEL = parse_llm_string(SNIFF_LLM)

# Corrige modelo do Google
if "google" in API_BASE:
    model_map = {
        "gemini-2.5-flash": "gemini-3.6-flash",
        "gemini-2.0-flash": "gemini-3.6-flash",
        "gemini-1.5-flash": "gemini-3.6-flash",
        "gemini-1.5-pro": "gemini-3.6-flash",
        "gemini-2.0-pro-exp": "gemini-3.6-flash",
    }
    if MODEL in model_map:
        print(Fore.YELLOW + f"[!] Modelo '{MODEL}' atualizado para '{model_map[MODEL]}'.")
        MODEL = model_map[MODEL]

DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}

# ==================== PLAYWRIGHT ====================
PLAYWRIGHT_AVAILABLE = False
try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    pass

def get_hook_script():
    return """
    (function() {
        const originalFetch = window.fetch;
        window.fetch = function(...args) {
            const url = args[0];
            const options = args[1] || {};
            const payload = options.body ? options.body : null;
            const method = options.method || 'GET';
            const headers = options.headers || {};
            window.__sniff_requests = window.__sniff_requests || [];
            window.__sniff_requests.push({
                url: url.toString(),
                method: method,
                headers: JSON.stringify(headers),
                payload: payload ? payload.toString() : null,
                type: 'fetch'
            });
            return originalFetch.apply(this, args);
        };

        const originalOpen = XMLHttpRequest.prototype.open;
        const originalSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function(method, url, ...rest) {
            this._sniff_method = method;
            this._sniff_url = url;
            return originalOpen.apply(this, [method, url, ...rest]);
        };
        XMLHttpRequest.prototype.send = function(body) {
            const url = this._sniff_url;
            const method = this._sniff_method;
            window.__sniff_requests = window.__sniff_requests || [];
            window.__sniff_requests.push({
                url: url.toString(),
                method: method,
                payload: body ? body.toString() : null,
                type: 'xhr'
            });
            return originalSend.apply(this, [body]);
        };

        const originalPushState = history.pushState;
        history.pushState = function(state, title, url) {
            window.__sniff_routes = window.__sniff_routes || [];
            if (url) {
                window.__sniff_routes.push({
                    url: url.toString(),
                    type: 'pushState'
                });
            }
            return originalPushState.apply(this, arguments);
        };
    })();
    """

def fetch_page_playwright(url, timeout=90, debug=False):
    if not PLAYWRIGHT_AVAILABLE:
        return None, None, None, [], [], []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                user_agent=DEFAULT_HEADERS["User-Agent"],
                ignore_https_errors=True,
                extra_http_headers={
                    "Accept": DEFAULT_HEADERS["Accept"],
                    "Accept-Language": DEFAULT_HEADERS["Accept-Language"],
                }
            )
            page = context.new_page()
            page.add_init_script(get_hook_script())

            network_endpoints = []
            def capture_request(request):
                if request.resource_type in ["xhr", "fetch"]:
                    url = request.url
                    method = request.method
                    network_endpoints.append({"url": url, "method": method})
            page.on("request", capture_request)

            try:
                response = page.goto(url, timeout=timeout*1000, wait_until="networkidle")
                if not response:
                    browser.close()
                    return None, None, None, [], [], []
                page.wait_for_timeout(3000)
                html = page.content()
                final_url = page.url
                headers = response.headers

                sniff_requests = page.evaluate("window.__sniff_requests || []")
                sniff_routes = page.evaluate("window.__sniff_routes || []")

                hook_requests = [
                    {"url": req["url"], "method": req["method"], "payload": req.get("payload")}
                    for req in sniff_requests if req.get("url")
                ]
                hook_routes = [
                    {"url": route["url"]}
                    for route in sniff_routes if route.get("url")
                ]

                browser.close()
                return html, headers, final_url, network_endpoints, hook_requests, hook_routes
            except Exception as e:
                if debug:
                    print(Fore.RED + f"[DEBUG] Playwright erro (networkidle): {e}")
                try:
                    if debug:
                        print(Fore.YELLOW + "[DEBUG] Tentando Playwright com domcontentloaded...")
                    response = page.goto(url, timeout=timeout*1000, wait_until="domcontentloaded")
                    if not response:
                        browser.close()
                        return None, None, None, [], [], []
                    page.wait_for_timeout(2000)
                    html = page.content()
                    final_url = page.url
                    headers = response.headers
                    browser.close()
                    return html, headers, final_url, network_endpoints, [], []
                except Exception as e2:
                    if debug:
                        print(Fore.RED + f"[DEBUG] Playwright fallback falhou: {e2}")
                    browser.close()
                    return None, None, None, [], [], []
    except Exception as e:
        if debug:
            print(Fore.RED + f"[DEBUG] Playwright falhou: {e}")
        return None, None, None, [], [], []

# ==================== CLIENTE IA ====================
LLM_CREDIT_ERROR = False

def repair_json(text):
    match = re.search(r'\{.*\}', text, re.DOTALL)
    if not match:
        return None
    candidate = match.group(0)
    open_braces = candidate.count('{') - candidate.count('}')
    open_brackets = candidate.count('[') - candidate.count(']')
    if open_braces > 0:
        candidate += '}' * open_braces
    if open_brackets > 0:
        candidate += ']' * open_brackets
    try:
        return json.loads(candidate)
    except:
        return None

def call_llm(prompt: str, retries=3, timeout=180, debug=False) -> str:
    global LLM_CREDIT_ERROR
    if LLM_CREDIT_ERROR:
        return ""

    if "google" in API_BASE.lower():
        url = f"{API_BASE.rstrip('/')}/models/{MODEL}:generateContent?key={SNIFF_API_KEY}"
        headers = {"Content-Type": "application/json"}
        data = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 4096}
        }
        for attempt in range(retries):
            try:
                resp = requests.post(url, headers=headers, json=data, timeout=timeout)
                if resp.status_code != 200:
                    if debug:
                        print(Fore.RED + f"[!] Google IA erro: status {resp.status_code}")
                        print(Fore.YELLOW + f"[!] Resposta: {resp.text[:500]}")
                    if attempt < retries - 1:
                        time.sleep(2 ** attempt)
                    continue
                resp.raise_for_status()
                result = resp.json()
                return result["candidates"][0]["content"]["parts"][0]["text"]
            except requests.exceptions.Timeout:
                if debug:
                    print(Fore.YELLOW + f"[!] Timeout Google IA (tentativa {attempt+1})")
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
            except Exception as e:
                if debug:
                    print(Fore.RED + f"[!] Erro Google IA: {e}")
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
        return ""

    url = f"{API_BASE.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {SNIFF_API_KEY}",
        "Content-Type": "application/json"
    }
    data = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
        "max_tokens": 2000,
        "response_format": {"type": "json_object"}
    }
    for attempt in range(retries):
        try:
            resp = requests.post(url, headers=headers, json=data, timeout=timeout)
            if resp.status_code == 402:
                print(Fore.RED + "[!] Créditos esgotados (402). Interrompendo chamadas da IA.")
                LLM_CREDIT_ERROR = True
                return ""
            if resp.status_code != 200:
                if debug:
                    print(Fore.RED + f"[!] IA erro: status {resp.status_code}")
                    print(Fore.YELLOW + f"[!] Resposta: {resp.text[:500]}")
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
                continue
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except requests.exceptions.Timeout:
            if debug:
                print(Fore.YELLOW + f"[!] Timeout na IA (tentativa {attempt+1})")
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
        except Exception as e:
            if debug:
                print(Fore.RED + f"[!] Erro na IA: {e}")
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
    return ""

def analyze_structure_with_ai(consolidated, debug=False):
    target_domain = consolidated.get("target_domain", "alvo")

    # Envia uma amostra representativa (até 30 endpoints ativos)
    all_endpoints = consolidated.get("all_active_endpoints", [])
    endpoints = all_endpoints[:30]
    params = consolidated.get("all_parameters", [])[:20]
    forms = consolidated.get("all_forms", [])[:5]

    endpoint_urls = [ep.get("url", "") for ep in endpoints]
    forms_summary = [{"action": f.get("action", ""), "method": f.get("method", ""), "params": f.get("params", [])[:3]} for f in forms]

    # Prompt simplificado – deixamos a IA fazer a análise sozinha
    prompt = f"""
Analise os seguintes dados extraídos de uma varredura do site {target_domain}:

Parâmetros encontrados (amostra): {json.dumps(params)}
Endpoints ativos (amostra): {json.dumps(endpoint_urls)}
Formulários: {json.dumps(forms_summary)}

Com base nesses dados, identifique:
- Padrões de rotas dinâmicas (ex: /noticias/{{slug}})
- Endpoints adicionais que podem existir (inferidos)
- Mapeamento de parâmetros para endpoints
- Tecnologia/CMS mais provável
- Um resumo da estrutura observada

Forneça sua resposta exclusivamente em JSON, sem texto adicional, no formato:
{{
  "dynamic_routes": ["padrões de rotas"],
  "inferred_endpoints": ["endpoints adicionais"],
  "parameter_mappings": [{{"endpoint": "/busca", "params": ["q", "categoria"]}}],
  "cms_tech": "Tecnologia/CMS provável",
  "summary": "Resumo da estrutura observada"
}}
"""
    response = call_llm(prompt, retries=3, timeout=180, debug=debug)
    if not response:
        if debug:
            print(Fore.RED + "[!] IA retornou vazio. Verifique a chave ou o modelo.")
        return {}

    recusa_keywords = ["cannot fulfill", "cannot perform", "não posso", "não é possível", "not allowed", "policy"]
    if any(kw in response.lower() for kw in recusa_keywords):
        if debug:
            print(Fore.RED + f"[!] IA recusou a solicitação: {response[:200]}")
        return {"error": "IA recusou a solicitação", "raw": response}

    try:
        return json.loads(response)
    except json.JSONDecodeError:
        repaired = repair_json(response)
        if repaired:
            return repaired
        match = re.search(r'\{.*\}', response, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except:
                pass
        if debug:
            print(Fore.RED + f"[!] IA resposta não é JSON: {response[:200]}")
        return {"raw": response, "error": "Falha no parsing"}

# ==================== FUNÇÕES AUXILIARES ====================
def extract_domain(url):
    parsed = urlparse(url)
    netloc = parsed.netloc.lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    return netloc

def is_same_domain(url1, url2):
    return extract_domain(url1) == extract_domain(url2)

def is_valid_param_name(name):
    if not name or len(name) < 2:
        return False
    if re.search(r'[^a-zA-Z0-9_\-]', name):
        return False
    if name[0] in ('_', '$'):
        return False
    if name.isdigit():
        return False
    if name.lower() in ('var', 'let', 'const', 'function', 'return', 'null', 'undefined', 'true', 'false'):
        return False
    return True

def is_valid_endpoint(endpoint):
    if not endpoint or len(endpoint) < 3:
        return False
    if any(ord(c) < 32 for c in endpoint):
        return False
    # Apenas caracteres comuns em URLs e placeholders
    allowed_pattern = r'^[a-zA-Z0-9_\-/.?=&%#:\[\]@!$()*+,;~{}]+$'
    if not re.match(allowed_pattern, endpoint):
        return False
    if not (endpoint.startswith('/') or endpoint.startswith('./') or endpoint.startswith('http://') or endpoint.startswith('https://') or endpoint.startswith('//')):
        return False
    if endpoint.startswith(('http://', 'https://')):
        if ' ' in endpoint:
            return False
        parsed = urlparse(endpoint)
        if not parsed.netloc or '.' not in parsed.netloc:
            return False
    return True

def fetch_page_fallback(url, timeout=15, debug=False):
    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    variants = [url]
    parsed_orig = urlparse(url)
    if parsed_orig.scheme == "http":
        variants.append(url.replace("http://", "https://", 1))
    if not parsed_orig.netloc.startswith("www."):
        variants.append(url.replace(parsed_orig.netloc, "www." + parsed_orig.netloc, 1))
    for attempt_url in variants:
        try:
            resp = session.get(attempt_url, timeout=timeout, allow_redirects=True, verify=True)
            if debug:
                print(Fore.CYAN + f"[DEBUG] Tentativa: {attempt_url} -> Status {resp.status_code}, Final: {resp.url}")
            if is_same_domain(resp.url, url):
                if resp.status_code in (200, 403):
                    return resp.text, resp.headers, resp.url, [], [], []
        except Exception as e:
            if debug:
                print(Fore.RED + f"[DEBUG] Erro em {attempt_url}: {e}")
    return None, None, None, [], [], []

def fetch_page(url, timeout=15, debug=False):
    if PLAYWRIGHT_AVAILABLE:
        html, headers, final_url, net_eps, hook_reqs, hook_routes = fetch_page_playwright(url, timeout=90, debug=debug)
        if html:
            return html, headers, final_url, net_eps, hook_reqs, hook_routes
        else:
            if debug:
                print(Fore.YELLOW + "[DEBUG] Playwright falhou, usando requests fallback.")
    else:
        if debug:
            print(Fore.YELLOW + "[DEBUG] Playwright não instalado. Usando requests (sem JS).")
    return fetch_page_fallback(url, timeout, debug)

def check_endpoint(url, timeout=5, baseline_size=None, baseline_hash=None, strict=False, session=None):
    try:
        sess = session if session else requests
        resp = sess.get(url, timeout=timeout, allow_redirects=False, headers=DEFAULT_HEADERS, verify=True)
        if resp.status_code == 200:
            if strict:
                content = resp.content
                if baseline_size is not None and len(content) == baseline_size:
                    return None
                if baseline_hash is not None and hashlib.md5(content).hexdigest() == baseline_hash:
                    return None
            return {"url": url, "status": resp.status_code, "size": len(resp.content)}
        return None
    except Exception:
        return None

def normalize_route(route):
    route = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '{uuid}', route, flags=re.IGNORECASE)
    route = re.sub(r'(?<![a-zA-Z])[0-9]+(?![a-zA-Z])', '{id}', route)
    return route

# ==================== EXTRAÇÃO TRADICIONAL ====================
def extract_all_params(html):
    soup = BeautifulSoup(html, "html.parser")
    params = set()
    for inp in soup.find_all(["input", "textarea", "select"]):
        name = inp.get("name") or inp.get("id")
        if name and is_valid_param_name(name):
            params.add(name)
    for a in soup.find_all("a", href=True):
        parsed = urlparse(a["href"])
        if parsed.query:
            for p in parse_qs(parsed.query).keys():
                if is_valid_param_name(p):
                    params.add(p)
    for script in soup.find_all("script"):
        if script.string:
            matches = re.findall(r'[?&](\w+)=', script.string)
            for m in matches:
                if is_valid_param_name(m):
                    params.add(m)
    return list(params)

def extract_forms(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    seen = set()
    for form in soup.find_all("form"):
        action = form.get("action")
        method = form.get("method", "GET").upper()
        inputs = [inp.get("name") for inp in form.find_all(["input", "textarea", "select"]) if inp.get("name") and is_valid_param_name(inp.get("name"))]
        action_str = action or ''
        key = hashlib.md5((action_str + method + str(sorted(inputs))).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        forms.append({
            "action": urljoin(base_url, action) if action else base_url,
            "method": method,
            "params": inputs
        })
    return forms

def extract_links(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for a in soup.find_all("a", href=True):
        full = urljoin(base_url, a["href"])
        if full.startswith(("http://", "https://")):
            links.append(full)
    return links

def extract_scripts(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    scripts = []
    for script in soup.find_all("script", src=True):
        full = urljoin(base_url, script["src"])
        if full.startswith(("http://", "https://")):
            scripts.append(full)
    return scripts

def extract_inline_scripts(html):
    soup = BeautifulSoup(html, "html.parser")
    inline = []
    for script in soup.find_all("script", src=False):
        if script.string:
            inline.append(script.string)
    return inline

def fetch_js_contents_list(scripts, html, debug=False):
    contents = []
    for url in scripts:
        try:
            resp = requests.get(url, timeout=8, headers=DEFAULT_HEADERS, verify=True)
            if resp.status_code == 200:
                contents.append(resp.text)
        except Exception as e:
            if debug:
                print(Fore.YELLOW + f"[DEBUG] Erro ao baixar JS {url}: {e}")
    inline_scripts = extract_inline_scripts(html)
    contents.extend(inline_scripts)
    return contents

# ==================== EXTRAÇÃO DE JS (EXPANDIDA) ====================
def extract_from_js_advanced(js_contents_list, base_url, base_domain, debug=False):
    endpoints = set()
    params = set()

    all_js = "\n".join(js_contents_list)

    patterns = [
        r'fetch\s*\(\s*["\']([^"\']+)["\']',
        r'fetch\s*\(\s*`([^`]+)`',
        r'axios\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
        r'axios\.(?:get|post|put|delete|patch)\s*\(\s*`([^`]+)`',
        r'\.(?:get|post|ajax)\s*\(\s*["\']([^"\']+)["\']',
        r'router\.(?:push|replace)\s*\(\s*["\']([^"\']+)["\']',
        r'history\.(?:push|replace)\s*\(\s*["\']([^"\']+)["\']',
        r'window\.location\.(?:href|pathname)\s*=\s*["\']([^"\']+)["\']',
        r'\.open\s*\(\s*["\'](?:GET|POST|PUT|DELETE|PATCH)["\'],\s*["\']([^"\']+)["\']',
        r'`\s*(/[\w\-/]*\$\{[\w]+\}[\w\-/]*)\s*`',
        r'option\s*:\s*["\'](com_[a-zA-Z0-9_]+)["\']',
        r'task\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'view\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'controller\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'Itemid\s*:\s*["\']([0-9]+)["\']',
        r'["\']([^"\']+\?[^"\']*=[^"\']*)["\']',
    ]

    for pat in patterns:
        for match in re.finditer(pat, all_js, re.IGNORECASE):
            endpoint = match.group(1).strip()
            if not endpoint:
                continue
            if not is_valid_endpoint(endpoint):
                continue
            if endpoint.startswith(('http://', 'https://')):
                if extract_domain(endpoint) == base_domain:
                    endpoints.add(endpoint)
            elif endpoint.startswith('/') or endpoint.startswith('./'):
                if endpoint.startswith('./'):
                    endpoint = endpoint[1:]
                full = urljoin(base_url, endpoint)
                if full.startswith(('http://', 'https://')):
                    if extract_domain(full) == base_domain:
                        endpoints.add(full)
                else:
                    endpoints.add(full)
            if '?' in endpoint:
                parsed = urlparse(endpoint if endpoint.startswith('http') else urljoin(base_url, endpoint))
                if parsed.query:
                    for p in parse_qs(parsed.query).keys():
                        if is_valid_param_name(p):
                            params.add(p)

    route_patterns = [
        r'["\'](/(?:wp-json|wp-admin|administrator|components|api|v[0-9]|rest|graphql|odata|soap|transparencia|licitacao|portal|busca|ajax|contrato|edital|noticia|servico|produto|usuario|login|logout|auth|painel|dashboard|admin|gestao|financas|rh|compras|almoxarifado|patrimonio|protocolo|processo|documento|arquivo|download|upload|import|export|relatorio|estatistica|monitoramento|indicador|metrica|ouvidoria|licitacao|pregao|ata|diario|oficial|publicacao)[/a-zA-Z0-9_\-?=&]*)["\']',
    ]

    for pat in route_patterns:
        for match in re.finditer(pat, all_js):
            endpoint = match.group(1)
            if not endpoint or not is_valid_endpoint(endpoint):
                continue
            if not endpoint.startswith(('http://', 'https://')):
                full = urljoin(base_url, endpoint)
                if full.startswith(('http://', 'https://')):
                    if extract_domain(full) == base_domain:
                        endpoints.add(full)
                else:
                    endpoints.add(full)
            else:
                if extract_domain(endpoint) == base_domain:
                    endpoints.add(endpoint)

    if debug:
        print(Fore.CYAN + f"[DEBUG] JS Regex extraiu {len(endpoints)} endpoints e {len(params)} parâmetros")
    return list(endpoints), list(params)

# ==================== EXTRAÇÃO REGEX (EXPANDIDA) ====================
def advanced_regex_extract(js_content, base_url, base_domain, debug=False):
    endpoints = set()
    patterns = [
        r'["\'](/administrator/[a-zA-Z0-9_\-/&?=]+)["\']',
        r'["\'](/components/[a-zA-Z0-9_\-/]+)["\']',
        r'["\'](/wp-json/[a-zA-Z0-9_\-/]+)["\']',
        r'["\'](/wp-admin/admin-ajax\.php\?[^"\']*)["\']',
        r'["\'](/(?:transparencia|licitacao|portal|busca|ajax|contrato|edital|noticia|servico|produto|usuario|login|logout|auth|painel|dashboard|admin|gestao|financas|rh|compras|almoxarifado|patrimonio|protocolo|processo|documento|arquivo|download|upload|import|export|relatorio|estatistica|monitoramento|indicador|metrica|ouvidoria|licitacao|pregao|ata|diario|oficial|publicacao)[/a-zA-Z0-9_\-?=&]*)["\']',
        r'["\'](/(?:api|v[0-9]+|rest|graphql|odata|soap)/[a-zA-Z0-9_\-/?=&]+)["\']',
        r'["\'](/(?:[a-zA-Z0-9_\-/]*\?[a-zA-Z0-9_\-=&]+))["\']',
        r'fetch\s*\(\s*["\']((?:/|\./|https?:/)[^"\']+)["\']',
        r'axios\.(?:get|post|put|delete|patch)\s*\(\s*["\']((?:/|\./|https?:/)[^"\']+)["\']',
        r'\.(?:get|post|ajax)\s*\(\s*["\']((?:/|\./|https?:/)[^"\']+)["\']',
        r'`((?:/|\.[^`]*)\$\{[^}]+\}[^`]*)`',
        r'path\s*:\s*["\']((?:/)[^"\']+)["\']',
        r'to\s*=\s*["\']((?:/)[^"\']+)["\']',
        r'option\s*:\s*["\'](com_[a-zA-Z0-9_]+)["\']',
        r'task\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'controller\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'view\s*:\s*["\']([a-zA-Z0-9_]+)["\']',
        r'Itemid\s*:\s*["\']([0-9]+)["\']',
        r'["\'](/(?:[a-zA-Z0-9_\-/]+\.(?:php|asp|aspx|jsp|do|action|json|xml|txt|pdf|zip|sql|tar|gz))(?:\?[^"\']*)?)["\']',
    ]
    for pat in patterns:
        for match in re.finditer(pat, js_content):
            endpoint = match.group(1)
            if not endpoint or not is_valid_endpoint(endpoint):
                continue
            if "${" in endpoint or "[data-" in endpoint:
                continue
            if endpoint.startswith('./'):
                endpoint = endpoint[1:]
            if not endpoint.startswith(('http://', 'https://')):
                full = urljoin(base_url, endpoint)
                if full.startswith(('http://', 'https://')):
                    if extract_domain(full) == base_domain:
                        endpoints.add(full)
                else:
                    endpoints.add(full)
            else:
                if extract_domain(endpoint) == base_domain:
                    endpoints.add(endpoint)

    params = set()
    for ep in endpoints:
        parsed = urlparse(ep)
        if parsed.query:
            for p in parse_qs(parsed.query).keys():
                if is_valid_param_name(p):
                    params.add(p)
    if debug:
        print(Fore.CYAN + f"[DEBUG] Regex extraiu {len(endpoints)} endpoints")
    return list(endpoints), list(params)

# ==================== FUZZING CONTEXTUAL ====================
def contextual_fuzzing(html, base_url, params_list):
    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text()
    words = re.findall(r'\b([a-zçáéíóúãõâêîôûàèìòù]{4,})\b', text.lower())
    common_terms = set(words)
    param_map = {
        "licitação": ["exercicio", "modalidade", "numero", "ano", "orgao"],
        "contrato": ["numero", "ano", "fornecedor", "valor"],
        "edital": ["numero", "ano", "modalidade", "objeto"],
        "notícia": ["categoria", "id", "slug", "data"],
        "transparência": ["exercicio", "mes", "ano", "orgao"],
        "serviço": ["categoria", "id", "local"],
        "produto": ["categoria", "id", "nome"],
        "usuário": ["id", "nome", "email", "login"],
        "login": ["user", "password", "email", "token"],
        "search": ["q", "query", "termo", "categoria"],
        "filter": ["categoria", "data", "status", "tipo"],
        "documento": ["id", "tipo", "numero", "ano"],
        "processo": ["id", "numero", "ano", "orgao"],
    }
    generated_params = []
    for word in common_terms:
        for key, params in param_map.items():
            if key in word or word in key:
                generated_params.extend(params)
    for p in params_list:
        if is_valid_param_name(p):
            generated_params.append(p)
    generated_params = list(set(generated_params))
    fuzz_endpoints = []
    for ep in ["/api", "/search", "/filter", "/busca", "/documento", "/processo"]:
        if generated_params:
            query = "&".join([f"{p}=test" for p in generated_params[:5]])
            fuzz_endpoints.append(f"{ep}?{query}")
    return fuzz_endpoints, generated_params

# ==================== WORDLIST BASE ====================
def build_wordlist():
    base = [
        "api", "api/v1", "api/v2", "api/v3", "api/checkout", "api/payment", "api/orders",
        "api/users", "api/auth", "api/login", "api/register", "api/oauth", "api/token",
        "graphql", "graphiql", "swagger", "swagger-ui", "docs", "redoc",
        "admin", "administrator", "login", "signin", "auth", "oauth",
        "wp-admin", "wp-config.php", "phpmyadmin", "mysql", "pgadmin", "adminer",
        ".env", "config", "settings", "backup", "dump", "export", "download",
        "files", "uploads", "tmp", ".git", ".git/config", ".git/HEAD", ".svn",
        "robots.txt", "sitemap.xml", "crossdomain.xml", "server-status", "health",
        "phpinfo.php", "info.php", "test.php",
        "console", "dashboard", "panel", "cpanel", "webmail", "mail",
        "ftp", "sftp", "ssh", "redis", "memcached", "elasticsearch",
        "kibana", "grafana", "prometheus", "metrics",
        "actuator", "actuator/health", "actuator/info", "actuator/metrics",
        "swagger.json", "openapi.json", "api-docs",
        "v1", "v2", "v3", "version",
        "test", "dev", "stage", "staging", "prod",
        "backup.zip", "backup.tar.gz", "dump.sql", "dump.tar",
        "old", "new", "temp", "tmp", "logs", "log",
        "error", "errors", "debug", "status",
        "ping", "healthcheck", "ready", "live",
        "assets", "static", "media", "images", "css", "js",
        "lib", "vendor", "node_modules", "bower_components",
        "wp-json", "wp-json/wp/v2", "wp-json/wp/v2/posts", "wp-json/wp/v2/pages",
        "wp-admin/admin-ajax.php", "wp-admin/admin-post.php",
        "xmlrpc.php", "wp-content", "wp-includes",
        "api/v1", "api/v2", "api/user", "api/login", "api/register",
        "storage", "public", "vendor",
        "transparencia", "licitacao", "portal", "busca", "ajax", "contrato", "edital",
        "noticia", "servico", "produto", "usuario", "login", "logout", "auth",
        "painel", "dashboard", "admin", "gestao", "financas", "rh", "compras",
        "almoxarifado", "patrimonio", "protocolo", "processo", "documento",
        "ouvidoria", "pregao", "ata", "diario", "oficial", "publicacao",
    ]
    endpoints = set()
    for p in base:
        endpoints.add(urljoin("/", p))
        if "." not in p and not p.endswith("/"):
            for ext in [".php", ".html", ".asp", ".aspx", ".jsp", ".do", ".action", ".json", ".xml"]:
                endpoints.add(urljoin("/", p + ext))
    return list(endpoints)

def discover_subdomains(domain, debug=False):
    subs = [
        "api", "app", "admin", "dev", "staging", "test", "pay", "payment", "checkout",
        "auth", "login", "cdn", "static", "mail", "webmail", "ftp", "sftp", "ssh",
        "redis", "memcached", "elasticsearch", "kibana", "grafana", "prometheus",
        "monitor", "metrics", "status", "health", "internal", "private", "vpn",
        "remote", "backup", "files", "uploads", "media", "assets", "images",
        "js", "css", "lib", "vendor", "node", "docs", "wiki", "blog", "forum",
        "support", "help", "community", "store", "shop", "cart", "checkout",
        "old", "new", "beta", "alpha", "sandbox", "demo", "stage", "preprod"
    ]
    found = []
    for sub in subs:
        candidate = f"{sub}.{domain}"
        try:
            socket.gethostbyname(candidate)
            found.append(candidate)
            if debug:
                print(Fore.GREEN + f"[+] Subdomínio encontrado: {candidate}")
        except socket.gaierror:
            continue
    return found

# ==================== SCAN DE UM DOMÍNIO ====================
def scan_single_domain(target_url, strict=False, debug=False):
    print(Fore.CYAN + f"[*] Escaneando {target_url}")

    html, headers, final_url, net_eps, hook_reqs, hook_routes = fetch_page(target_url, timeout=20, debug=debug)
    if not html:
        print(Fore.RED + f"[!] Falha ao acessar {target_url}")
        return None
    if not is_same_domain(final_url, target_url):
        print(Fore.RED + f"[!] Redirecionou para domínio externo {final_url}, ignorando.")
        return None

    print(Fore.GREEN + f"[+] Página carregada: {final_url}")
    base_domain = extract_domain(final_url)

    params = extract_all_params(html)
    forms = extract_forms(html, final_url)
    links = extract_links(html, final_url)
    scripts = extract_scripts(html, final_url)

    js_list = fetch_js_contents_list(scripts, html, debug)
    js_endpoints, js_params = extract_from_js_advanced(js_list, final_url, base_domain, debug=debug)
    print(Fore.YELLOW + f"[+] Extração de JS encontrou {len(js_endpoints)} endpoints e {len(js_params)} parâmetros.")

    all_js_text = "\n".join(js_list)
    regex_endpoints, regex_params = advanced_regex_extract(all_js_text, final_url, base_domain, debug=debug)
    print(Fore.YELLOW + f"[+] Regex encontrou {len(regex_endpoints)} endpoints e {len(regex_params)} parâmetros.")

    hook_urls = [req["url"] for req in hook_reqs if extract_domain(req["url"]) == base_domain and is_valid_endpoint(req["url"])] + \
                [route["url"] for route in hook_routes if extract_domain(route["url"]) == base_domain and is_valid_endpoint(route["url"])]
    if hook_urls:
        print(Fore.YELLOW + f"[+] Hooks capturaram {len(hook_urls)} requisições/rotas do domínio.")
    net_urls = [ep["url"] for ep in net_eps if extract_domain(ep["url"]) == base_domain and is_valid_endpoint(ep["url"])]
    if net_urls:
        print(Fore.YELLOW + f"[+] Rede capturou {len(net_urls)} requisições do domínio.")

    fuzz_endpoints, fuzz_params = contextual_fuzzing(html, final_url, params)
    if fuzz_endpoints:
        print(Fore.YELLOW + f"[+] Fuzzing contextual gerou {len(fuzz_endpoints)} endpoints e {len(fuzz_params)} parâmetros.")

    all_endpoints = set(regex_endpoints) | set(js_endpoints) | set(hook_urls) | set(net_urls)
    params = list(set(p for p in params if is_valid_param_name(p)) |
                  set(p for p in regex_params if is_valid_param_name(p)) |
                  set(p for p in js_params if is_valid_param_name(p)) |
                  set(p for p in fuzz_params if is_valid_param_name(p)))

    wordlist = build_wordlist()
    endpoints_to_test = set(wordlist)
    endpoints_to_test.update(all_endpoints)
    endpoints_to_test.update(fuzz_endpoints)
    for link in links:
        if is_same_domain(link, final_url):
            parsed = urlparse(link)
            path = parsed.path
            if path and path not in endpoints_to_test and len(path) > 1 and is_valid_endpoint(path):
                endpoints_to_test.add(path)

    endpoints_to_test_abs = []
    for ep in endpoints_to_test:
        if ep.startswith(('http://', 'https://')):
            if extract_domain(ep) == base_domain and is_valid_endpoint(ep):
                endpoints_to_test_abs.append(ep)
        else:
            full = urljoin(final_url, ep)
            if extract_domain(full) == base_domain and is_valid_endpoint(full):
                endpoints_to_test_abs.append(full)
    endpoints_to_test = list(set(endpoints_to_test_abs))
    print(Fore.MAGENTA + f"[*] Testando {len(endpoints_to_test)} endpoints (somente do domínio) ...")

    baseline_size = len(html) if strict else None
    baseline_hash = hashlib.md5(html.encode()).hexdigest() if strict else None

    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)

    active_endpoints = []
    with ThreadPoolExecutor(max_workers=60) as executor:
        futures = {executor.submit(check_endpoint, ep, 5, baseline_size, baseline_hash, strict, session): ep for ep in endpoints_to_test}
        for future in tqdm(as_completed(futures), total=len(futures), desc="Verificando rotas"):
            res = future.result()
            if res:
                active_endpoints.append(res)

    normalized_endpoints = {}
    for ep in active_endpoints:
        url = ep["url"]
        path = urlparse(url).path
        norm = normalize_route(path)
        if norm not in normalized_endpoints:
            normalized_endpoints[norm] = ep
    active_endpoints = list(normalized_endpoints.values())

    resultado = {
        "url": final_url,
        "parameters": params,
        "forms": forms,
        "links_count": len(links),
        "js_endpoints": list(all_endpoints),
        "fuzz_endpoints": fuzz_endpoints,
        "active_endpoints": active_endpoints,
    }
    return resultado

# ==================== SCAN PRINCIPAL ====================
def scan_target(target_url, subdomains=False, no_ai=False, strict=False, debug=False):
    print(Fore.CYAN + f"[*] Iniciando scan em {target_url}")
    if not PLAYWRIGHT_AVAILABLE:
        print(Fore.YELLOW + "[!] Playwright não instalado. Instale: pip install playwright && playwright install chromium")
        print(Fore.YELLOW + "    Usando requests (sem renderização/hooking).")
    else:
        print(Fore.GREEN + "[+] Playwright disponível. Renderização e hooking ativados.")

    base_domain = extract_domain(target_url)
    urls_to_scan = [target_url]

    if subdomains:
        print(Fore.CYAN + "[*] Descobrindo subdomínios...")
        sub_list = discover_subdomains(base_domain, debug=debug)
        if sub_list:
            print(Fore.GREEN + f"[+] Encontrados {len(sub_list)} subdomínios.")
            for sub in sub_list:
                urls_to_scan.append(f"https://{sub}")
                urls_to_scan.append(f"http://{sub}")
        else:
            print(Fore.YELLOW + "[!] Nenhum subdomínio encontrado via DNS. Usando lista estática.")
            static_subs = ["api", "app", "admin", "dev", "staging", "test", "pay", "auth", "login", "cdn"]
            for sub in static_subs:
                urls_to_scan.append(f"https://{sub}.{base_domain}")
                urls_to_scan.append(f"http://{sub}.{base_domain}")

    urls_to_scan = list(set(urls_to_scan))
    print(Fore.MAGENTA + f"[*] Serão escaneados {len(urls_to_scan)} domínios/subdomínios.")

    all_results = []
    for url in urls_to_scan:
        result = scan_single_domain(url, strict=strict, debug=debug)
        if result:
            all_results.append(result)

    consolidated = {
        "target_domain": base_domain,
        "scanned_urls": [r["url"] for r in all_results],
        "all_parameters": [],
        "all_forms": [],
        "all_active_endpoints": [],
        "all_js_endpoints": [],
        "all_fuzz_endpoints": [],
    }

    for res in all_results:
        valid_params = [p for p in res.get("parameters", []) if is_valid_param_name(p)]
        consolidated["all_parameters"].extend(valid_params)
        consolidated["all_forms"].extend(res.get("forms", []))
        for ep in res.get("active_endpoints", []):
            if extract_domain(ep["url"]) == base_domain:
                consolidated["all_active_endpoints"].append(ep)
        for ep in res.get("js_endpoints", []):
            if extract_domain(ep) == base_domain and is_valid_endpoint(ep):
                consolidated["all_js_endpoints"].append(ep)
        consolidated["all_fuzz_endpoints"].extend(res.get("fuzz_endpoints", []))

    consolidated["all_parameters"] = list(set(p for p in consolidated["all_parameters"] if is_valid_param_name(p)))
    consolidated["all_js_endpoints"] = list(set(consolidated["all_js_endpoints"]))

    ai_analysis = {}
    if not no_ai and not LLM_CREDIT_ERROR:
        print(Fore.CYAN + "[*] Enviando dados consolidados para IA (análise estrutural)...")
        ai_analysis = analyze_structure_with_ai(consolidated, debug=debug)
        if ai_analysis and "error" in ai_analysis:
            print(Fore.YELLOW + f"[!] IA retornou erro: {ai_analysis.get('error')}")
            ai_analysis = {}
        else:
            timestamp = int(time.time())
            ia_report_file = f"sniff_analysis_{timestamp}.json"
            with open(ia_report_file, "w") as f:
                json.dump(ai_analysis, f, indent=2, ensure_ascii=False)
            print(Fore.GREEN + f"[+] Análise da IA salva em {ia_report_file}")
            md_file = f"sniff_analysis_{timestamp}.md"
            with open(md_file, "w") as f:
                f.write(f"# Análise do site {base_domain}\n\n")
                f.write(f"Data: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                f.write("## Rotas Dinâmicas\n")
                for route in ai_analysis.get("dynamic_routes", []):
                    f.write(f"- {route}\n")
                f.write("\n## Endpoints Inferidos\n")
                for ep in ai_analysis.get("inferred_endpoints", []):
                    f.write(f"- {ep}\n")
                f.write("\n## Mapeamento de Parâmetros\n")
                for mapping in ai_analysis.get("parameter_mappings", []):
                    f.write(f"- {mapping.get('endpoint')}: {', '.join(mapping.get('params', []))}\n")
                f.write(f"\n## Tecnologia\n{ai_analysis.get('cms_tech', 'N/A')}\n")
                f.write(f"\n## Resumo\n{ai_analysis.get('summary', 'N/A')}\n")
            print(Fore.GREEN + f"[+] Relatório Markdown salvo em {md_file}")
    elif no_ai:
        print(Fore.YELLOW + "[*] Análise de IA ignorada (--no-ai).")
    else:
        print(Fore.YELLOW + "[*] Análise de IA ignorada devido a créditos esgotados.")

    report = {
        "target": target_url,
        "domain": base_domain,
        "scan_date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "subdomains_scan": subdomains,
        "strict_mode": strict,
        "playwright_used": PLAYWRIGHT_AVAILABLE,
        "results": all_results,
        "consolidated": consolidated,
        "ai_analysis": ai_analysis
    }

    json_file = f"sniff_report_{int(time.time())}.json"
    with open(json_file, "w") as f:
        json.dump(report, f, indent=2)
    print(Fore.GREEN + f"[+] Relatório consolidado salvo em {json_file}")

    print(Fore.CYAN + "\n========== RESUMO CONSOLIDADO ==========")
    print(Fore.YELLOW + f"Domínios escaneados: {len(all_results)}")
    print(Fore.YELLOW + f"Total de parâmetros únicos (limpos): {len(consolidated['all_parameters'])}")
    print(Fore.YELLOW + f"Total de endpoints ativos (domínio): {len(consolidated['all_active_endpoints'])}")
    if ai_analysis:
        print(Fore.GREEN + "\n========== ANÁLISE DA IA ==========")
        print(json.dumps(ai_analysis, indent=2, ensure_ascii=False))
    print(Fore.GREEN + "\n[+] Scan concluído.")

if __name__ == "__main__":
    print(Fore.CYAN + BANNER)
    parser = argparse.ArgumentParser(description="sniff.py v7.8.1 – Scanner de Parâmetros, Rotas e Endpoints com IA")
    parser.add_argument("-u", "--url", required=True, help="URL alvo")
    parser.add_argument("--subdomains", action="store_true", help="Descobrir e escanear subdomínios")
    parser.add_argument("--no-ai", action="store_true", help="Pular análise da IA")
    parser.add_argument("--strict", action="store_true", help="Mitigar Soft 404 (tamanho + hash)")
    parser.add_argument("--debug", action="store_true", help="Exibir mensagens de depuração")
    args = parser.parse_args()

    target = args.url.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    scan_target(target, subdomains=args.subdomains, no_ai=args.no_ai, strict=args.strict, debug=args.debug)
