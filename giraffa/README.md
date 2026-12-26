# GiraffaDesktop

Графическая сессия Nomad: композитор с рабочим столом (`display/`), общие библиотеки (`shared/`, `toolkit/`) и программы (`examples/`). Это форк настольной оболочки GiraffaDesktop для Linux. С 26 декабря 2026 года он живёт здесь, вместе со своей историей.

Как рабочий стол устроен на Nomad, что готово и чего ещё нет — в [DISPLAY.md](../user-servers/DISPLAY.md), §11. Общий план самого проекта — в [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md).

## Сборка

Рабочий стол — порт `giraffa` ([recipe.toml](../user-servers/ports/giraffa/recipe.toml)). Он попадает в профиль `desktop`, отдельно его собирает эта команда:

```sh
python3 scripts/build.py port giraffa
```

Пяти чужих библиотек (HarfBuzz, litehtml, NanoVG, libwebp, FlatBuffers) в дереве нет: сборка один раз скачивает их по версиям, закреплённым в рецепте. CMake находит их через `GIRAFFA_EXTERN_DIR`. LunaSVG и Vulkan-бэкенд NanoVG лежат в `extern/`.

Тесты идут на машине сборки. Нужны заголовки Wayland и Vulkan:

```sh
giraffa/tools/ci.sh          # сборка в out/giraffa-host и ctest
giraffa/tools/ci.sh --full   # ещё раз, с ASan и UBSan
```

## Изменения из исходного проекта

История форка соединена с историей Nomad, поэтому новое из исходного GiraffaDesktop приходит слиянием. Опция `subtree` кладёт его в этот каталог:

```sh
git fetch ../../GiraffaDesktop ascetic-shell
git merge -Xsubtree=giraffa FETCH_HEAD
```

Каталогов `extern/boost` и `extern/fontconfig-2.16.0` и подмодулей исходного проекта здесь нет. Если слияние предложит их вернуть или обновить, удалите их, а новую версию библиотеки впишите в рецепт.
