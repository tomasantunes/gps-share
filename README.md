# GPS Share

App Express que mostra publicamente a tua localização em `/home`, gerida num painel `/admin` protegido por utilizador e password definidos no `.env`.

## Arrancar

```bash
npm install
npm start
```

- Público: http://localhost:3000/home
- Admin: http://localhost:3000/admin

As credenciais estão no `.env` (`ADMIN_USER` / `ADMIN_PASS`). Foi gerado um `.env` com segredos aleatórios; muda a password se quiseres. O `.env.example` explica cada variável.

## Como o telemóvel envia a localização

Não há forma de "ligar a conta Google": a Google não tem nenhuma API pública para ler a localização da partilha do Maps, da Cronologia ou do Encontrar o meu dispositivo. Por isso o telemóvel tem de enviar a posição diretamente para o servidor. Há duas opções, e nenhuma obriga a publicar uma app na Play Store.

### Opção 1: browser (sem instalar nada)
Abres `/admin` no Chrome do telemóvel e carregas em **Começar a partilhar**. Funciona só enquanto a página está aberta e o ecrã ligado (a página mantém o ecrã aceso). Exige **HTTPS**.

### Opção 2: app de rastreio já existente (recomendado, funciona em segundo plano)
O painel mostra um URL secreto de envio. Cola-o numa destas apps gratuitas:

| App | Onde | Configuração |
|---|---|---|
| OwnTracks | Play Store / F-Droid | Modo HTTP, URL = URL de envio |
| GPSLogger | F-Droid / GitHub | Custom URL: `URL&lat=%LAT&lon=%LON&acc=%ACC&time=%TIMESTAMP&batt=%BATT` |
| Traccar Client | Play Store | Server URL = URL de envio |

**No Xiaomi (HyperOS/MIUI)**, para a app não ser morta em segundo plano: bateria "Sem restrições", ativa o arranque automático, localização "Permitir sempre" e bloqueia a app nos recentes.

## Privacidade

- Em público, as coordenadas são arredondadas (`PUBLIC_PRECISION`, por defeito 3 casas decimais ≈ 110 m). As coordenadas exatas só aparecem no admin.
- O botão **Esconder localização** tira-a de `/home` de imediato, sem parar o envio.
- Se o URL de envio vazar, muda o `INGEST_TOKEN` no `.env` e reinicia.

## Pôr online com nginx (HTTPS)

```nginx
server {
    server_name gps.exemplo.pt;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    # listen 443 ssl; + certificados (ex.: certbot --nginx)
}
```

Com o nginx à frente, põe `TRUST_PROXY=1` no `.env`. Assim o cookie de sessão fica marcado como `Secure`, o limite de tentativas de login usa o IP real e o URL de envio aparece com `https://`. Para manter a app a correr: `pm2 start server.js --name gps-share` ou um serviço systemd.

## Estrutura

```
server.js          servidor Express (auth, API, receção das apps)
views/             login.html, admin.html, home.html
public/style.css   estilos
data/state.json    última posição e estado de visibilidade (criado automaticamente)
```
