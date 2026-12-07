# Attack on Titan 3 (A.O.T. 3) — Полный русификатор

[![Build & Release](https://img.shields.io/badge/Windows-Installer%20.exe-1f6f4a)](https://github.com/Santaniel0/aot3-ru-localization/releases/latest)
[![Coverage](https://img.shields.io/badge/Перевод-44%20422%20строки-blue)](#особенности)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Полная текстовая локализация **Attack on Titan 3 / A.O.T. 3** (Steam / PC) на русский язык с открытым исходным кодом.  
Переведены сюжетные субтитры, все диалоги, меню, PC-настройки, подсказки клавиш, обучение, навыки, снаряжение и энциклопедия.

> **Важно:** репозиторий **не содержит** оригинальных файлов игры или ключей Koei Tecmo. Установщик патчит ваши собственные файлы `data1.arc` и `data4.arc` локально и автоматически создаёт резервные копии.

---

## Особенности

- **100% текстового покрытия:** все **722** таблицы текста (`data1.arc` + `data4.arc`), **44 422** строки.
- **Отдельный пункт «Русский» в меню языков:** заменяет слот `Français` → `Русский` во всех 9 языках интерфейса. Английский, японский и остальные 6 языков остаются полностью нетронутыми.
- **Поддержка мужского и женского пола главного героя:** задействованы нативные теги движка `<pronoun>муж|жен</pronoun>` (**815** тегов в **742** строках) — персонажи обращаются к вашему герою/героине в правильном роде.
- **Каноничная аниме-терминология:** *Титаны*, *Разведкорпус*, *УПМ*, *Громовые копья*, *Гарнизон*, *Военная полиция*, *Эрен Йегер*, *Микаса Аккерман*, *Армин Арлерт*, *Леви*, *Ханджи Зоэ*, *Эрвин Смит*, *Стена Мария / Роза / Сина*, *Сигансина*, *Марли*, *Парадиз* (см. [GLOSSARY.md](GLOSSARY.md)).
- **Оригинальный шрифт с кириллицей:** игра поддерживает кириллицу из коробки — модификация шрифтов не требуется.
- **Безопасная установка и откат:** автоматический поиск папки Steam, автобэкап `data1.arc.bak` / `data4.arc.bak` и кнопка «Удалить / Вернуть оригинал».

---

## Установка (Windows)

1. Закройте игру **A.O.T. 3**, если она запущена.
2. Скачайте **`AOT3_RuInstaller.exe`** со страницы [Releases](https://github.com/Santaniel0/aot3-ru-localization/releases/latest).
3. Запустите `AOT3_RuInstaller.exe`:
   - Установщик автоматически найдёт папку с игрой в Steam (при необходимости укажите путь вручную через **«Обзор...»**).
   - Нажмите **«Установить русификатор»** (займёт ~5 секунд).
4. Запустите игру → откройте **Display Language** (или **Settings → Display Language**) → выберите **«Русский»**.

> **О предупреждении Windows SmartScreen:** установщик не имеет платной цифровой подписи, поэтому Windows может показать окно «Защита системы». Нажмите *«Подробнее» → «Выполнить в любом случае»*, либо соберите `.exe` самостоятельно из открытого исходного кода за 2 секунды командой `build.bat` (Visual Studio не нужна).

---

## Установка на Linux / Steam Deck (через Proton / CLI)

Установщик поддерживает работу из командной строки без GUI:

```bash
# Установка
AOT3_RuInstaller.exe --install "/path/to/steamapps/common/AOT3"

# Удаление и возврат оригинальных файлов
AOT3_RuInstaller.exe --uninstall "/path/to/steamapps/common/AOT3"
```

---

## Удаление русификатора

- Запустите `AOT3_RuInstaller.exe` и нажмите **«Удалить / Вернуть оригинал»** — восстановятся сохранённые `.bak`-копии `data1.arc` и `data4.arc`.
- Либо в Steam: *ПКМ по игре → Свойства → Установленные файлы → Проверить целостность файлов игры*.

---

## Сборка из исходников

На Windows 10/11 достаточно запустить [`build.bat`](build.bat) — скрипт использует встроенный в Windows компилятор `.NET Framework 4.x` (`csc.exe`), упаковывает папку `translations/` внутрь ресурса и собирает единый `dist\AOT3_RuInstaller.exe`.

---

## Структура репозитория

```text
├── src/
│   ├── Aot3Patcher.cs       # Чтение/запись Katana Engine .arc и TextBin, автопоиск Steam, бэкап/откат
│   ├── InstallerForm.cs     # WinForms GUI и CLI-интерфейс установщика
│   └── PackPayload.cs       # Упаковщик translations/ во встроенный zip-ресурс
├── translations/            # 10 открытых UTF-8 TSV-файлов по категориям (все 722 таблицы, 44 422 строки)
├── tests/
│   └── Aot3LocTests.cs      # Набор из 10 бинарных тестов целостности
├── .github/workflows/       # Автоматическая сборка релиза в GitHub Actions
├── build.bat                # Локальная сборка AOT3_RuInstaller.exe в 1 клик
├── GLOSSARY.md              # Глоссарий терминов и правил перевода
└── CONTRIBUTING.md          # Инструкция по правкам и Pull Request
```

---

## English Summary

Full Russian fan localization for **Attack on Titan 3 / A.O.T. 3 (Steam / PC)** covering all **44,422** lines across `data1.arc` and `data4.arc`, with native dual-gender `<pronoun>male|female</pronoun>` protagonist support (815 tags). Replaces the `Français` slot with `Русский` across all 9 language menus while leaving English and the other 7 languages untouched. No copyrighted game assets are included in this repository — the open-source installer patches your local game archives in-place with automatic backup and one-click uninstall.

---

## Отказ от ответственности

Это некоммерческий фанатский проект. *Attack on Titan / A.O.T. 3* и все связанные торговые марки принадлежат Hajime Isayama, Kodansha и Koei Tecmo Games Co., Ltd. Нашли опечатку или неточность в переводе? Открывайте Issue или присылайте Pull Request (см. [CONTRIBUTING.md](CONTRIBUTING.md)).
