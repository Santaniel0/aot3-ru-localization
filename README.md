# Attack on Titan 3 (A.O.T. 3) — Полный русификатор

[![Скачать бесплатно в Telegram](https://img.shields.io/badge/Скачать%20бесплатно-@VhodEstBot%20(%21AOT3)-26A5E4?logo=telegram&logoColor=white)](https://t.me/VhodEstBot)
[![Coverage](https://img.shields.io/badge/Перевод-44%20422%20строки-1f6f4a)](#особенности)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Полная текстовая локализация **Attack on Titan 3 / A.O.T. 3** (Steam / PC) на русский язык с открытым исходным кодом.  
Переведены сюжетные субтитры, все диалоги, меню, PC-настройки, подсказки клавиш, обучение, навыки, снаряжение и энциклопедия.

> **Важно:** репозиторий **не содержит** оригинальных файлов игры или ключей Koei Tecmo. Установщик патчит ваши собственные файлы `data1.arc` и `data4.arc` локально и автоматически создаёт резервные копии.

---

## Скриншоты из игры

| Обучение | Диалоги и субтитры в игре | Экран загрузки (энциклопедия) |
| :---: | :---: | :---: |
| ![Обучение — Вылазки за Стены](screenshots/screenshot_tutorial_expeditions.jpg) | ![Субтитры в диалоге — Камиль](screenshots/screenshot_subtitles_kamil.jpg) | ![Экран загрузки — Передовые базы](screenshots/screenshot_loading_bases.jpg) |

---

## Как скачать и установить (БЕСПЛАТНО)

Готовый портативный установщик **`AOT3_RuInstaller.exe`** (1,34 МБ) выдаётся **бесплатно** в Telegram-боте:

1. Откройте бота **[@VhodEstBot](https://t.me/VhodEstBot)** в Telegram.
2. Отправьте команду:
   ```text
   !AOT3
   ```
3. Бот бесплатно отправит готовый файл **`AOT3_RuInstaller.exe`**.
4. Закройте игру **A.O.T. 3**, запустите `AOT3_RuInstaller.exe` и нажмите **«Установить русификатор»** (установщик сам найдёт папку Steam и сделает бэкап оригиналов за ~5 секунд).
5. Запустите игру → **Display Language** (или **Settings → Display Language**) → выберите **«Русский»** *(бывший слот Français)*.

> **О предупреждении Windows SmartScreen:** установщик не имеет платной цифровой подписи, поэтому Windows может показать окно «Защита системы». Нажмите *«Подробнее» → «Выполнить в любом случае»*, либо проверьте открытый исходный код в этом репозитории и соберите `.exe` самостоятельно за 2 секунды командой `build.bat`.

---

## Особенности

- **100% текстового покрытия:** все **722** таблицы текста (`data1.arc` + `data4.arc`), **44 422** строки.
- **Отдельный пункт «Русский» в меню языков:** заменяет слот `Français` → `Русский` во всех 9 языках интерфейса. Английский, японский и остальные 6 языков остаются полностью нетронутыми.
- **Поддержка мужского и женского пола главного героя:** задействованы нативные теги движка `<pronoun>муж|жен</pronoun>` (**815** тегов в **742** строках) — персонажи обращаются к вашему герою/героине в правильном роде.
- **Каноничная аниме-терминология:** *Титаны*, *Разведкорпус*, *УПМ*, *Громовые копья*, *Гарнизон*, *Военная полиция*, *Эрен Йегер*, *Микаса Аккерман*, *Армин Арлерт*, *Леви*, *Ханджи Зоэ*, *Эрвин Смит*, *Стена Мария / Роза / Сина*, *Сигансина*, *Марли*, *Парадиз* (см. [GLOSSARY.md](GLOSSARY.md)).
- **Исправленный пропорциональный шрифт кириллицы (`v1.1.0`):** откалиброваны межбуквенные интервалы 66 русских букв (`А–Я`, `а–я`, `Ё`, `ё`), `Ω` и тире `—` в родном SDF-шрифте игры `R_G1N[ENG]` (`0x741774E9`) для Face 0 (субтитры, обучение, баннеры) и Face 2 (заголовки/HUD) без изменения 76-МБ контейнера `0xa700bdbf.fdata`.
- **Безопасная установка и откат:** автоматический поиск папки Steam, автобэкап `data1.arc.bak`, `data4.arc.bak` и `root.rdb.bak` в `.aot3-ru-backup\` и кнопка «Удалить / Вернуть оригинал».

---

## Установка на Linux / Steam Deck (через Proton / CLI)

Установщик из [@VhodEstBot](https://t.me/VhodEstBot) поддерживает работу из командной строки без GUI:

```bash
# Установка
AOT3_RuInstaller.exe --install "/path/to/steamapps/common/AOT3"

# Удаление и возврат оригинальных файлов
AOT3_RuInstaller.exe --uninstall "/path/to/steamapps/common/AOT3"
```

---

## Удаление русификатора

- Запустите `AOT3_RuInstaller.exe` и нажмите **«Удалить / Вернуть оригинал»** — восстановятся сохранённые `.bak`-копии `data1.arc`, `data4.arc` и `root.rdb` (а внешний файл шрифта `0x741774e9.file` будет удалён).
- Либо в Steam: *ПКМ по игре → Свойства → Установленные файлы → Проверить целостность файлов игры*.

---

## Самостоятельная сборка из исходников

На Windows 10/11 можно собрать установщик вручную — достаточно запустить [`build.bat`](build.bat) (используется встроенный в Windows компилятор `.NET Framework 4.x`, Visual Studio не нужна).

---

## Структура репозитория

```text
├── src/
│   ├── Aot3Patcher.cs       # Чтение/запись Katana Engine .arc и TextBin, автопоиск Steam, бэкап/откат
│   ├── Aot3FontPatcher.cs   # Патчер пропорциональных интервалов кириллицы в SDF-шрифте R_G1N[ENG] (0x741774E9)
│   ├── InstallerForm.cs     # WinForms GUI и CLI-интерфейс установщика
│   └── PackPayload.cs       # Упаковщик translations/ во встроенный zip-ресурс
├── translations/            # 10 открытых UTF-8 TSV-файлов по категориям (все 722 таблицы, 44 422 строки)
├── tests/
│   └── Aot3LocTests.cs      # Набор из 10 бинарных тестов целостности
├── build.bat                # Локальная сборка AOT3_RuInstaller.exe в 1 клик
├── GLOSSARY.md              # Глоссарий терминов и правил перевода
└── CONTRIBUTING.md          # Инструкция по правкам и Pull Request
```

---

## English Summary

Full Russian fan localization for **Attack on Titan 3 / A.O.T. 3 (Steam / PC)** covering all **44,422** lines across `data1.arc` and `data4.arc`, with native dual-gender `<pronoun>male|female</pronoun>` protagonist support (815 tags). Replaces the `Français` slot with `Русский` across all 9 language menus while leaving English and the other 7 languages untouched. Get the free ready-to-run installer via Telegram bot [@VhodEstBot](https://t.me/VhodEstBot) (`!AOT3`) or build locally with `build.bat`.

---

## Отказ от ответственности

Это некоммерческий фанатский проект. *Attack on Titan / A.O.T. 3* и все связанные торговые марки принадлежат Hajime Isayama, Kodansha и Koei Tecmo Games Co., Ltd. Нашли опечатку или неточность в переводе? Открывайте Issue или присылайте Pull Request (см. [CONTRIBUTING.md](CONTRIBUTING.md)).
