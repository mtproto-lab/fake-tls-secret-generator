# fake-tls-secret-generator (`ee-gen`)

DevOps-утилита для раздельной генерации ключей `telemt` и клиентских Fake-TLS (`ee`) секретов, сборки ссылок `tg://proxy` строго с голым IP и технического аудита доменов-масок (`TLS 1.3` + `ALPN h2` + `X25519`).

> **Веб-генератор в браузере (WebCrypto, без отправки ключей на сервер):** [titanproxy.tech/tools/ee-generator](https://titanproxy.tech/tools/ee-generator?utm_source=github&utm_medium=readme&utm_campaign=gen&utm_content=top).
>
> **Если нужен готовый узел без настройки сервера:** 30-минутный бесплатный тест доступен в [@TitanTGProxy_bot](https://t.me/TitanTGProxy_bot?start=seed_gh_gen_top) (аудио- и видеозвонки через MTProto-прокси не проходят).

## Какие ошибки решает `ee-gen`

1. **Разделение форматов `telemt` и клиента:**
   - В `config.toml` (`[access.users]`) прописывается **32-hex ядро** без префикса `ee`.
   - В `tg://proxy` / `t.me/proxy` передаётся **`ee` + `32-hex` + `hex(domain)`** (или его `base64url`-форма).
2. **Контроль параметра `server=`:** по умолчанию `ee-gen generate` принимает только голый IPv4/IPv6 в `--ip`, чтобы ссылка не зависела от DNS-резолвинга на стороне провайдера.
3. **Аудит домена-маски (`check-domain`):** обычного HTTPS `200 OK` недостаточно. Утилита проверяет обязательное наличие **TLS 1.3**, согласование **ALPN `h2`**, поддержку **X25519**, валидную цепочку сертификатов и срок действия домена, сортируя кандидатов по TLS RTT.

Использует общий пакет `pkg/secret` из [mtproto-proxy-checker](https://github.com/mtproto-lab/mtproto-proxy-checker) и не отправляет никакой телеметрии.

## Быстрый старт

Скачайте бинарник из [Releases](https://github.com/mtproto-lab/fake-tls-secret-generator/releases) или соберите из исходников (Go 1.24+):

```bash
go install github.com/mtproto-lab/fake-tls-secret-generator/cmd/ee-gen@latest
```

### Генерация ключа и фрагмента `config.toml`

```bash
ee-gen generate --domain example.com --ip 198.51.100.42 --port 443 --name node_user
```

С предварительной проверкой домена-маски (`--verify`):

```bash
ee-gen generate --domain example.com --ip 198.51.100.42 --verify
```

### Сравнение кандидатов в домены-маски

```bash
ee-gen check-domain example.com www.iana.org
```

## Документация и смежные репозитории

- Теория форматов ключей: [Форматы секрета MTProto: отличия базового ключа, `dd` и `ee`](https://titanproxy.tech/docs/mtproto-secret-dd-vs-ee?utm_source=github&utm_medium=readme&utm_campaign=gen&utm_content=docs)
- Разбор параметров URI: [Параметры ссылки `tg://proxy`](https://titanproxy.tech/docs/tg-proxy-link-structure?utm_source=github&utm_medium=readme&utm_campaign=gen&utm_content=docs)
- Безопасность и шифрование: [Что видит прокси-сервер Telegram](https://titanproxy.tech/docs/proxy-traffic-encryption?utm_source=github&utm_medium=readme&utm_campaign=gen&utm_content=docs)
- [mtproto-proxy-checker](https://github.com/mtproto-lab/mtproto-proxy-checker) — проверка готовых ссылок `tg://proxy`
- [telemt-docker](https://github.com/mtproto-lab/telemt-docker) — hardened Docker-шаблон для `telemt`
- [mtproto-guide-ru](https://github.com/mtproto-lab/mtproto-guide-ru) — справочник по диагностике MTProto

---

Готовый выделенный доступ с 30-минутным тестом без администрирования сервера: [@TitanTGProxy_bot](https://t.me/TitanTGProxy_bot?start=seed_gh_gen_foot).
