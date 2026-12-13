# Jove для Nomad

Jove 5.0.0 собирается в статический x86-64 ELF для Nomad и входит в USB-образы профилей `console` и `full`. Редактор работает в полноэкранном терминале Nomad. В `nsh` запустите `jove` или `jove имя-файла`.

| Действие | Клавиши |
| --- | --- |
| Открыть файл | `Ctrl+X`, затем `Ctrl+F` |
| Сохранить | `Ctrl+X`, затем `Ctrl+S` |
| Выйти | `Ctrl+X`, затем `Ctrl+C` |
| Открыть интерактивный учебник | `Esc`, затем `T` |

Порт поддерживает пользовательский `$HOME/.joverc`. Подпроцессы, запуск команд оболочки и восстановление после аварии отключены. Редактор использует байтовую модель текста Jove.

## Сборка

Порт описан в [recipe.toml](recipe.toml): закреплённая ревизия с GitHub, правки `nomad.patch` и шаги. На машине сборки нужны Git, GNU Make, patch, nroff (groff) и компилятор C. Формат рецепта — в [описании портов](../README.md).

```sh
python3 scripts/build.py port jove
python3 scripts/build.py usb --profile console
```

[Исходный проект Jove](https://github.com/jonmacs/jove)
