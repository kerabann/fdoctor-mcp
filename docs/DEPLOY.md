# Деплой fdoctor-mcp

Сервис — один контейнер: HTTP MCP на `:8000`, состояние в `/data` (device id, токены).
Ниже — прод-вариант: Docker Compose + nginx с TLS.

## 1. Что нужно

- сервер с Docker и Docker Compose;
- домен, направленный на сервер (например, `mcp.example.com`);
- открытые 80/443 (8000 наружу не публикуем).

## 2. Подготовка каталога данных

Контейнер работает от uid `10001`, поэтому каталог данных должен быть ему доступен:

```bash
mkdir -p /srv/fdoctor-mcp/data
sudo chown -R 10001:10001 /srv/fdoctor-mcp/data
```

Если монтируете `./data` из репозитория — сделайте `chown` после первого `docker compose up`.

## 3. Запуск

```bash
git clone <repo> /srv/fdoctor-mcp-src
cd /srv/fdoctor-mcp-src
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8000/healthz   # {"status":"ok"}
```

Проверка «сквозь» MCP (creds — реальные):

```bash
python examples/smoke_test.py http://127.0.0.1:8000/mcp <номер_карты> '<пароль>'
```

## 4. nginx + TLS

`/etc/nginx/sites-available/fdoctor-mcp`:

```nginx
server {
    listen 80;
    server_name mcp.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name mcp.example.com;

    ssl_certificate     /etc/letsencrypt/live/mcp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mcp.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Streamable HTTP: не буферизуем поток и не рвём долгие ответы
        proxy_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
```

Сертификат: `certbot --nginx -d mcp.example.com`.

**Важно:** nginx по умолчанию передаёт `Host: mcp.example.com` — тогда включите защиту от
DNS-rebinding, указав домен в `ALLOWED_HOSTS`. Если прокси переписывает Host на `127.0.0.1`,
добавьте и его:

```yaml
environment:
  ALLOWED_HOSTS: "mcp.example.com,127.0.0.1,localhost"
```

## 5. Обновление

```bash
cd /srv/fdoctor-mcp-src
git pull
docker compose up -d --build
```

Volume `./data` сохраняется между пересборками — повторного логина не будет.

## 6. Бэкап и восстановление

Хранится всё в `data/`: `server.key` (соль для отпечатка пароля) и `users/*.json` (токены,
device id). Токены живут ~час и перевыпускаются сами, поэтому критичен в основном `server.key`.

```bash
tar czf fdoctor-mcp-data-$(date +%F).tgz -C /srv/fdoctor-mcp data
# восстановление
docker compose down
tar xzf fdoctor-mcp-data-YYYY-MM-DD.tgz -C /srv/fdoctor-mcp
sudo chown -R 10001:10001 /srv/fdoctor-mcp/data
docker compose up -d
```

## 7. Логи и диагностика

```bash
docker compose logs -f --tail=100
```

Что означают записи:

- `profile: pid=… (cached token)` — работа по кэшу, логина не было;
- `token rejected (1), re-login` — токен истёк, сервер перелогинился;
- `login failed for card ***1234: 300` — сработал лимит попыток авторизации на стороне API;
  подождите и не перезапускайте сервис с пустым volume;
- `Не-JSON ответ (301)` — путь без завершающего слэша; в клиенте включены редиректы, но если
  появится снова — проверьте `path` в `api.py`;
- `Расписание временно недоступно (… код 4)` — бэкенд расписания клиник недоступен
  (бывает в ночные часы); `find_slots` вернёт `unavailable: true` и график врача.

## 8. Вариант без Docker (systemd)

```ini
# /etc/systemd/system/fdoctor-mcp.service
[Unit]
Description=fdoctor-mcp
After=network.target

[Service]
WorkingDirectory=/srv/fdoctor-mcp
Environment=FDATA_DIR=/srv/fdoctor-mcp/data HOST=127.0.0.1 PORT=8000
ExecStart=/srv/fdoctor-mcp/.venv/bin/python -m fdoctor_mcp.server
Restart=always
User=fdoctor

[Install]
WantedBy=multi-user.target
```

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install .
sudo systemctl enable --now fdoctor-mcp
```

## 9. Безопасность

- Только HTTPS: логин и пароль идут в заголовках каждого запроса.
- Не логируйте заголовки (`X-Fdoctor-Password`) и не отдавайте `/mcp` в открытый интернет без
  ограничения доступа: при желании закройте basic-auth на nginx или VPN.
- Один экземпляр: кэш токенов и блокировки локальные, реплики не поддерживаются.
- Пароли в открытом виде не хранятся — только HMAC-отпечаток в `users/*.json`.
