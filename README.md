<h1 align="center">XTZGram for Android</h1>

<p align="center">
  Независимый форк официального <a href="https://github.com/TelegramMessenger/Telegram-Android">Telegram for Android</a> от <b>Fruzz</b> (<a href="https://gram.xtzhub.tech">gram.xtzhub.tech</a>).<br>
  Часть экосистемы <a href="https://github.com/0xFruzz/XTZGram">XTZGram Desktop</a> и <a href="https://github.com/0xFruzz/XTZGram-iOS">XTZGram iOS</a>.
</p>

## Установка
Скачайте `XTZGram-android-*.apk` со [страницы релизов](https://github.com/0xFruzz/XTZGram-Android/releases/latest) и установите на устройство Android (`arm64-v8a` / `armeabi-v7a`, пакет `tech.xtzhub.xtzgram` — ставится рядом с официальным Telegram).

## Сборка
Сборка автоматизирована через GitHub Actions ([android-build.yml](.github/workflows/android-build.yml)) с использованием секретов `TELEGRAM_API_ID` и `TELEGRAM_API_HASH`.

## Лицензия
Распространяется под [GNU GPL v2+](LICENSE) на основе [TelegramMessenger/Telegram-Android](https://github.com/TelegramMessenger/Telegram-Android).
