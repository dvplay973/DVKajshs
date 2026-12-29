# DVNex Attestation Diagnostic

Aplicativo Android local para comparar os dados de **Android Key Attestation** entre One UI e OneOS Guest.

## O que faz

- Gera uma chave EC P-256 temporária no `AndroidKeyStore`.
- Solicita atestação com um desafio aleatório de 32 bytes.
- Lê a cadeia X.509 retornada e a extensão Android Key Attestation (`1.3.6.1.4.1.11129.2.1.17`).
- Extrai `attestationSecurityLevel`, `keyMintSecurityLevel`, `RootOfTrust`, `deviceLocked`, `verifiedBootState` e níveis de patch quando disponíveis.
- Verifica validade temporal e assinaturas entre certificados adjacentes.
- Apaga a chave de teste no final.
- Não tem permissão de Internet, não envia relatórios e não exporta chaves privadas nem a cadeia completa.

## Limitações importantes

Este app **não** obtém um veredito do Play Integrity e não consegue provar que o Google aceitará o aparelho em `MEETS_DEVICE_INTEGRITY`. Também não valida a raiz da cadeia contra a lista oficial atual de raízes confiáveis da atestação Android, nem consulta estado de revogação. A verificação local de ligações de assinatura é apenas estrutural/criptográfica.

Os resultados mostram o que a implementação do Android Keystore/KeyMint entregou ao app naquele ambiente. `RootOfTrust` ausente, uma exceção ou uma cadeia sem extensão não deve ser interpretada isoladamente como prova de fraude ou de falha do hardware.

## Como compilar no Windows

1. Instale/abra o Android Studio e instale o Android SDK Platform 35.
2. Extraia esta pasta.
3. Confirme que o ambiente de build usa Java 17 e Gradle 8.11.1 (compatível com Android Gradle Plugin 8.9.1).
4. No Android Studio, escolha **Open** e selecione a pasta `DVNex-Attestation-Diagnostic`. Se o Android Studio pedir uma instalação Gradle local, configure Gradle 8.11.1; este pacote-fonte não inclui o executável Gradle nem o wrapper JAR.
5. Aguarde a sincronização do Gradle.
6. Use **Build > Build Bundle(s) / APK(s) > Build APK(s)**.
7. O APK de depuração ficará em `app\build\outputs\apk\debug\app-debug.apk`.

O ambiente em que este projeto foi criado não possui Android SDK, `aapt` ou Gradle instalado; por isso o APK não foi compilado aqui. O código Java passou por compilação sintática com stubs de API Android e o parser ASN.1 passou por um teste sintético, mas isso não substitui a compilação com o SDK real nem o teste num aparelho.

## Como testar

1. Instale o mesmo APK no One UI.
2. Abra o app e toque em **Executar diagnóstico**.
3. Copie o relatório e identifique-o como `ONE_UI`.
4. Entre no OneOS Guest, instale o mesmo APK e repita o teste.
5. Identifique o segundo relatório como `ONEOS_GUEST`.
6. Compare principalmente: nível KeyMint, `deviceLocked`, `verifiedBootState`, presença de `RootOfTrust`, níveis de patch e resultado da cadeia.

Não altere root, bootloader, módulos ou partições para executar o teste. Se o sistema informar erro, copie o relatório completo. Não publique certificados completos, IMEI, número de série ou outros identificadores pessoais.

## Compilar somente pelo celular (GitHub Actions)

Este projeto inclui `.github/workflows/android.yml` para compilar na infraestrutura do GitHub, sem Android Studio no aparelho.

1. No navegador do celular, entre em https://github.com e crie um repositório novo (por exemplo, `DVNex-Attestation-Diagnostic`). Pode ser privado.
2. Extraia o ZIP no celular, se o gerenciador de arquivos permitir. Envie **o conteúdo da pasta** para a raiz do repositório, preservando a pasta oculta `.github/workflows/android.yml`. Se o site móvel não mostrar envio de pastas, use a opção de enviar arquivos e selecione os arquivos e pastas do projeto; confirme que `.github/workflows/android.yml` também foi enviada.
3. Faça commit na branch `main`.
4. Abra a aba **Actions** do repositório. Se aparecer uma confirmação para habilitar workflows, habilite.
5. Abra **Build Android APK** e toque em **Run workflow** (se o push já iniciou a compilação, abra a execução mais recente).
6. Aguarde a execução ficar verde. Abra a execução e, em **Artifacts**, baixe `DVNex-Attestation-Diagnostic-debug-apk`.
7. Extraia o ZIP do artefato. Dentro estará `app-debug.apk`. Instale-o no Android.

O APK é de depuração, assinado automaticamente com uma chave de debug gerada pelo Gradle no ambiente de compilação. Não é um APK de publicação na Play Store.
