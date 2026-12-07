# fdoctor-mcp

MCP-сервер для личного кабинета **«Семейный доктор»** (FDOCTOR). Работает по Streamable HTTP,
учётные данные пользователя приходят в заголовках при подключении — отдельной настройки
логина/пароля на сервере не требуется.

Реализованы инструменты:

- **`get_user_info`** — профиль пациента (pid, ФИО, телефон, e-mail, баланс, программа, привилегии).
- **`list_directions`** — направления из ЛК, разложенные по статусам (см. ниже).
- **`list_analyses`** — результаты анализов: дата, группа, статус, число показателей, PDF.
- **`get_analysis`** — детали анализа: показатели по блокам, референсы, файлы.
- **`get_analysis_param`** — динамика одного показателя по времени.
- **`list_instrumental`** — инструментальные обследования (КТ/МРТ/УЗИ/рентген/ЭКГ) и файлы.
- **`get_instrumental`** — протокол обследования: расшифрованный текст заключения + PDF.
- **`list_visits`** — история визитов с составом результатов.
- **`get_visit`** — визит целиком: протоколы, анализы, назначения, направления, услуги.
- **`list_active_appointments`** — предстоящие записи на приём.
- **`find_doctors`** — поиск врача по фамилии/специальности.
- **`get_doctor`** — карточка врача и клиники, где он принимает (с URL аватара).
- **`get_doctor_photo`** — фото врача как MCP Image.
- **`list_clinics`** — клиники с адресами; сортировка по расстоянию от точки.
- **`find_slots`** — свободные слоты (врач/специальность/клиника/даты/время).
- **`book_appointment`** — запись на слот (только с `confirm=true`).
- **`cancel_appointment`** — отмена записи (только с `confirm=true`).
- **`list_prescriptions`** — назначения: активные и история.
- **`prescription_reasons`** — справочник причин отмены назначения.
- **`list_documents`** — документы медкарты (выписки, справки, копии, налоговый вычет).
- **`send_document_email`** — отправка документа на e-mail.
- **`order_tax_deduction`** — заказ справки для налогового вычета (с `confirm=true`).
- **`list_support_themes`**, **`send_support_message`** — обращение в поддержку.
- **`list_promotions`** — акции сети (фильтры по клинике, специальности, полу).
- **`eq_schedule`**, **`eq_family_passes`** — электронная очередь.
- **`list_chats`**, **`get_chat_messages`**, **`send_chat_message`** — чат с врачом.
- **`list_sk_requests`** — заявки на согласование со страховыми.
- **`showcase`** — витрина услуг (группы/услуги/поиск).
- **`list_receipts`**, **`get_receipt`** — счета, договоры и сметы.

## Как это работает

1. MCP-клиент подключается к `POST /mcp` и передаёт заголовки:
   `X-Fdoctor-Card-Number` и `X-Fdoctor-Password` (либо `Authorization: Basic base64(card:password)`).
2. При первом вызове инструмента сервер логинится в API (`auth/sign_in-card/`) и сохраняет
   `access_token` на volume в привязке к номеру карты и отпечатку пароля.
3. Следующие вызовы переиспользуют токен (`GET profile/`), пока API не ответит `error_code: 1`
   («токен истёк») — тогда сервер один раз перелогинивается и продолжает работу.
4. Если пароль в заголовках не совпадает с тем, под которым получен токен, кэш игнорируется
   и выполняется новый вход (неверный пароль вернёт ошибку API).

Повторные логины ограничены на стороне API (ошибка `300: Превышена частота попыток
авторизации`), поэтому кэш токена — не оптимизация, а необходимость.

## Направления (`list_directions`)

Ответ: `counts` (total/booked/not_booked/no_booking_required) и три списка с одинаковыми полями
направления. Статус вычисляется по полям API:

| Условие в ответе API | `status` | Смысл |
|---|---|---|
| `record != null` | `booked` | уже записан; в `record` дата, описание, `visit_id` |
| `planned: true`, `planned_title: "Записаться"` | `not_booked` | запись ещё нужна |
| `planned: false`, `planned_title: "Запись не требуется"` | `no_booking_required` | запись не нужна (например, лабораторные) |

Поля элемента: `id`, `type_id`, `title`, `group`, `text`, `specialty`, `specialtys`, `date`,
`expire_day`, `sender`, `price`, `prepayment`, `record`, `planned_title`, `status`.
URL-ы иконок и аватаров вырезаны, чтобы не засорять контекст модели.
Необязательный параметр `specs` повторяет фильтр `?specs=` из приложения.

## Анализы

`list_analyses(months, search, limit, offset)` → `count` (всего по фильтру), `items`, `months`
(доступные месяцы в формате `YYYY-MM`). `count` — общее число, `items` — страница (по умолчанию
20). Статусы: `good` («Норма»), `bad` («Отклонение»), `none`, `in_work`, `broken`, `not_payed`.

`get_analysis(analyze_id)` → шапка анализа (`name`, `group`, `sub_title`, `dt`, `status_name`,
`params_count`, `filename`, `pdf`), `results` — блоки показателей с `items`
(`name`, `result`, `unit`, `minval`/`maxval`, вычисленный `reference`, `status`, `comment`)
и `files` — список файлов результата (`name`, `url`, `ext`).

`get_analysis_param(param_id)` → `name`, `unit`, `points` (дата, значение, референс, статус) —
удобно смотреть динамику показателя.

Ссылки на PDF (`files[].url`, `pdf`) отдают файл напрямую, без AccessToken — это одноразовые
GUID-ссылки, но обращаться с ними стоит как с чувствительными данными.

## Инструментальные обследования

`list_instrumental(months, search, limit, offset)` → `count`, `items` (id, date, title, subtitle,
specialty, doctor, files, can_send_to_email), `months`. Тяжёлый текст протокола в список не
попадает.

`get_instrumental(protocol_id)` → тот же элемент плюс `text` — поле `html` из API (это
base64(HTML)) декодируется и превращается в читаемый текст заключения. У части записей
(например, ЭКГ) `html` пустой — остаётся только PDF в `files`.

PDF-протоколы (`files[].url`, `file_link`) отдаются напрямую, без AccessToken.

## Посещения врачей

`list_visits(months, search, limit, offset)` → `count` (всего визитов), `items`, `months`.
Элемент: `id`, `date`, `doctor`, `specialty`, `clinic`, `rating` и `results` — счётчики
`protocols` / `analyzes` / `prescriptions` / `directions` / `services`, чтобы сразу видеть,
у какого визита есть результаты.

`get_visit(visit_id)` → шапка визита плюс:

- `protocols` — «Рекомендации» и «Итоги визита»: текст (поле `html` — base64(HTML), декодируется),
  `files` (PDF визита);
- `analyzes` — результаты анализов этого визита (`id`, `name`, `status_name`): по `id` дальше
  работает `get_analysis`;
- `prescriptions` — назначения: лекарство, форма, инструкция, дата начала;
- `directions` — выданные направления;
- `services` — оказанные услуги с ценами.

## Запись на приём

Флоу: `list_active_appointments` → `find_doctors` / `list_clinics` → `find_slots` →
`book_appointment(schedule_id, duration, confirm=true)`.

`find_slots` принимает:

- `doctor` — id или фамилия («Лукьянчиков»);
- `specialty` — id или название («кардиолог», «Уролог»);
- `clinic_id` или `near_lat`/`near_lng` + `max_clinics` — тогда берутся ближайшие клиники
  по расстоянию (haversine);
- `date` (YYYY-MM-DD / today / tomorrow / DD.MM) либо `date_from`..`date_to` / `days`;
- `day_part` (0 — весь день, 1 — утро, 2 — вечер), `after_time`/`before_time` (HH:MM).

Ответ — плоский список слотов: `start`, `time`, `duration`, `schedule_id`, `doctor`, `specialty`,
`clinic`, `address`. `schedule_id` и `duration` идут в `book_appointment`.

Если бэкенд расписания отвечает `error_code 4` («Сервер временно недоступен» — бывает в ночные
часы обслуживания), `find_slots` не падает, а возвращает `unavailable: true`, причину и, если
заданы врач и клиника, `worktime` — часы приёма на ближайшие даты.

`book_appointment`/`cancel_appointment` требуют `confirm=true`: это реальные действия в клинике,
без флага инструмент откажется.

## Назначения, документы, очередь, чат

- `list_prescriptions(scope="active"|"history", search, months)` — лекарство, форма, инструкция,
  дата начала, отмена; `prescription_reasons` — причины отмены.
- `list_documents(kind, months)` — `kind`: `all`, `medical_card_extract`, `analyses_results`,
  `patient_document`, `medical_document_copy`, `tax_deduction`, `terminate_contract`.
  Документ содержит `files`, `status`, `data` заявки. `send_document_email(kind, document_id, email)`
  отправляет готовый документ на почту.
- `eq_schedule` / `eq_family_passes` — что доступно в электронной очереди (кабинеты, врачи,
  карты семьи). Создание талона требует NFC-метки (`uid`), поэтому в MCP не вынесено.
- `list_chats` → `get_chat_messages(chat_id)` → `send_chat_message(chat_id, text, confirm=true)`.
- `list_sk_requests` — заявки в страховые и справочник статусов.
- `showcase(group_id?, query?)` — группы услуг, услуги группы или поиск.
- `list_receipts` (invoice/contract/estimate) и `get_receipt(kind, receipt_id)`.

## Структура

```
fdoctor_mcp/        api.py (клиент API), server.py (MCP-инструменты), store.py (volume)
examples/           smoke_test.py — проверка развёрнутого сервиса
docs/DEPLOY.md      деплой: docker, nginx+TLS, обновление, бэкап, systemd
Dockerfile, docker-compose.yml, pyproject.toml
```

## Подключение к облачному Dot

См. [подключение по OAuth для Dot](docs/DOT.md).

## Запуск

Для запросов к API задайте `FD_API_SIGN_SECRET` в защищённом окружении сервера.

```bash
docker compose up -d --build
```

Прод-деплой (nginx, TLS, бэкап, обновление) — в [docs/DEPLOY.md](docs/DEPLOY.md).

Сервис слушает `:8000`, MCP-эндпоинт — `/mcp`, healthcheck — `/healthz`.
Данные (device id, токены) лежат в `./data` и переживают пересоздание контейнера.

## Подключение

Пример конфигурации MCP-клиента:

```json
{
  "mcpServers": {
    "fdoctor": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "X-Fdoctor-Card-Number": "TEST-CARD",
        "X-Fdoctor-Password": "********"
      }
    }
  }
}
```

Проверка из терминала (нужен `mcp` Python SDK):

```bash
python examples/smoke_test.py https://mcp.example.com/mcp TEST-CARD '********'
```

## Настройки

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `FDATA_DIR` | `/data` | Каталог volume для device id и токенов |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Адрес и порт HTTP-сервера |
| `ALLOWED_HOSTS` | — | Список `Host` через запятую для DNS-rebinding protection. Если пусто — защита выключена (сервис за прокси) |
| `FD_TOKEN_MAX_AGE` | `0` | Проактивный перелогин по возрасту токена в секундах (0 — только по ошибке API) |
| `FD_CARD_NUMBER` / `FD_PASSWORD` | — | Fallback-креды, если клиент не умеет заголовки (не рекомендуется) |
| `FD_API_BASE` | prod | Подмена базового URL API (например, dev-хост) |
| `LOG_LEVEL` | `INFO` | Уровень логирования |

## Данные на volume

```
/data/server.key                 # соль для отпечатка пароля, 0600
/data/users/<sha256(card)[:16]>.json
                                 # card_number, device, access_token, pid, issued_at, pwd_fp
```

Пароль в открытом виде не хранится — только HMAC-отпечаток (ключ в `server.key`).
Файлы создаются с правами `0600`.

## Безопасность

- Ставьте сервис за reverse-proxy с HTTPS: пароль и токен ходят в заголовках.
- Заголовки — это учётные данные: не логируйте их и не давайте доступ к `/mcp` кому попало.
- Контейнер работает от непривилегированного пользователя; volume должен быть доступен ему на запись
  (`chown -R 10001:10001 ./data` при монтировании с хоста).
- Один экземпляр рассчитан на несколько карт, но токены и device id у каждой карты свои.
- Кэш и блокировки локальные (файлы + asyncio-локи), поэтому запускайте одну реплику;
  для нескольких реплик нужен общий volume и внешняя блокировка.

## Разработка

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .
FDATA_DIR=./.devdata HOST=127.0.0.1 PORT=8000 python -m fdoctor_mcp.server
```

`.devdata/` — постоянный dev-volume: в нём лежат device id и токен, поэтому перезапуски
сервера не приводят к новому логину (у API есть лимит попыток авторизации). Не удаляйте его
без необходимости; каталог в `.gitignore`.

Спецификация API, по которой сделан клиент: `../openapi.yaml` (эндпоинты `auth/sign_in-card/`,
`profile/`).

## Ограничения

- Это неофициальный клиент: контракт восстановлен из приложения 2.6.1 и может измениться.
- Токен живёт около часа (по наблюдениям); сервер узнаёт об истечении по `error_code: 1`
  и перелогинивается сам. Повторные логины ограничены на стороне API (`error_code 300`).
- Бэкенд расписания (`scheduler/v2/*`) периодически отвечает `error_code 4`: `find_slots`
  в этом случае возвращает `unavailable: true` и график врача, `book_appointment` не сработает.
- Электронная очередь — только чтение: создание талона требует `uid` NFC-метки и физической карты.
- Чат, документы, назначения, счета, акции и поддержка реализованы; оплата и семейный доступ — нет.
