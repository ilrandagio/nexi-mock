# Nexi Mock — test delle Genesys Cloud Function (JWE)

Servizio **mock di Nexi** per provare le data action / Genesys Cloud Function:
riceve la richiesta cifrata (JWE), la decifra, risponde con i dati di esempio
dello swagger e **cifra la risposta** (RSA-OAEP-256 + A256GCM), come da specifica.
`/api/v1/health` risponde in chiaro.

## Requisito di raggiungibilità

Le data action girano su AWS: il mock deve essere su un **URL HTTPS pubblico con
certificato valido** (un self-signed non passa la validazione TLS). Il mock
ascolta in **HTTP**; mettilo dietro un tunnel/endpoint HTTPS.

Opzione rapida con un tunnel (dà un HTTPS valido):
```
# terminale 1
npm run keys          # genera ./keys (una volta)
npm start             # mock su http://localhost:8080

# terminale 2 — esempio con ngrok
ngrok http 8080       # -> https://<qualcosa>.ngrok-free.app
#   (equivalente con cloudflared: cloudflared tunnel --url http://localhost:8080)
```
Usa l'URL HTTPS del tunnel come **baseUrl** nelle data action.

## Chiavi (genkeys.js)

`node genkeys.js` crea due coppie in `./keys/` e stampa dove va ciascuna:

| File | Dove |
|---|---|
| `nexi.pub.pem`  | **Function** → `serverPublicKey` (cifra la richiesta) |
| `nexi.key.pem`  | **Mock** → `NEXI_PRIVATE_KEY` (decifra la richiesta) |
| `client.pub.pem`| **Mock** → `CLIENT_PUBLIC_KEY` (cifra la risposta) |
| `client.key.pem`| **Function** → `clientPrivateKey` (decifra la risposta) |

> In questo giro di test, la coppia "client" fa le veci della vostra (Banca Intesa):
> la pubblica la tiene il mock (al posto di Nexi), la privata la Function.

## Avvio e opzioni (env)

```
PORT=8080                              # porta HTTP
NEXI_PRIVATE_KEY_FILE=keys/nexi.key.pem
CLIENT_PUBLIC_KEY_FILE=keys/client.pub.pem
CLIENT_KID=client-test-1               # kid messo nell'header del JWE di risposta
ENCRYPT_RESPONSE=true                  # false per rispondere in chiaro (debug)
REQUIRE_BEARER=                        # se valorizzato, pretende Authorization: Bearer <valore>
```

## Configurazione della Function per puntare al mock

**Headers (clientContext):**
```
baseUrl          : https://<tunnel-https>        # URL del tunnel
path             : (impostato per azione, es. /api/v1/card/clientInfo)
serverKid        : nexi-test-1
clientKid        : client-test-1
alg              : RSA-OAEP-256
enc              : A256GCM
decryptResponse  : true
```
**Credentials / body template (event.config):**
```
serverPublicKey      : <contenuto di keys/nexi.pub.pem>
clientPrivateKey     : <contenuto di keys/client.key.pem>
apiToken             : TESTTOKEN                   # se avvii il mock con REQUIRE_BEARER=TESTTOKEN
```

## Endpoint e comportamento

| Endpoint | Esito del mock |
|---|---|
| `GET /api/v1/health` | `UP` in chiaro |
| `POST /api/v1/card/clientInfo` | `CLIENT_INFO_FOUND` (oib `00000000000` → `CLIENT_INFO_NOT_FOUND`) |
| `POST /api/v1/card/clientProfile` | `PROFILE_FOUND` (richiede `pan` e/o `oib`) |
| `POST /api/v1/card/checkPan` | `PAN_VALID` se 12–19 cifre, altrimenti `PAN_INVALID` |
| `POST /api/v1/card/ivrData` | `ELIGIBLE`; con `type=client` senza `ani` → `ANI_MISMATCH` |

Richiesta mancante/non decifrabile → `DECRYPT_ERROR` (400); bearer errato → `UNAUTHORIZED` (401).

## Note

- Zero dipendenze esterne (solo moduli Node). `jwe.js` è lo stesso usato dalle Function.
- Il mock usa `RSA-OAEP-256` + `A256GCM`, JWE compact, `application/jose`: identico alle Function.
