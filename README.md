# Анализ проекта 3FA

Первый коммит фиксирует отчёт и архив, которые находились в папке RBPO. Исходные модули 3FA добавлены отдельным коммитом. Результаты повторной работы сохранены в `results/`, а каждое исправление видно в истории Git.

## Результаты

| Этап | Результат | Файлы |
|---|---|---|
| SCA | Подтверждены шесть компонентов существующей Windows-сборки | [SBOM](results/sca/sbom.cdx.json), [сведения о версиях](results/sca/component-evidence.json), [импорты](results/sca/binary-imports.json), [решения](results/sca/decisions.tsv) |
| SAST | Clang-Tidy на восьми файлах — 36 предупреждений до правок, 32 после. Clang-Query — 1 совпадение до правок, 0 после | [Первый прогон](results/sast/before/clang-tidy.log), [классификация](results/sast/before/triage.tsv), [повторный прогон](results/sast/after/clang-tidy.log), [сравнение](results/sast/comparison.tsv) |
| Функциональные тесты | 20 из 23 до правок, 23 из 23 после первой правки и после обеих правок | [До правок](results/dast/before/functional.log), [первая правка](results/dast/intermediate/functional.log), [итог](results/dast/after/functional.log) |
| Диагностика сборки | Три проверки с AddressSanitizer, контрольное шифрование и расшифрование RSA, покрытие GCOV и проверка защиты стека и FORTIFY | [AddressSanitizer](results/dast/after/asan-core.log), [RSA](results/dast/after/rsa-roundtrip.log), [покрытие](results/dast/after/coverage.log), [настройки защиты](results/dast/after/build-protection.log) |

В исправлении HEX (CWE-20) проверяются допустимые цифры и чётность длины после нормализации, перед передачей строки декодеру Qt. Форматы с поддерживаемыми разделителями сохранены. Затем добавлена проверка диапазона для вычисления размера буфера, а индексы обработки блоков приведены к типу размера Qt.

В отчёте динамической части зафиксированы функциональные проверки, контрольные примеры и сборки с инструментированием. Фаззинг и подтверждение аварийного сбоя остались вне выполненной работы. SCA относится к сохранённой Windows-сборке, SAST — к выбранным восьми файлам C++. [Критерии практических заданий](https://pikov.expert/course-map.html)

## История изменений

```powershell
git log --oneline
git diff 0eb5873 e6a0faa -- source/3FA/src/kuznechikencryption.cpp
```

Для просмотра исходного кода можно открыть коммит `607294e`. Коммит `0eb5873` содержит исходный код вместе с инструментами и журналами проверки до исправлений.

## Повторный запуск

Команды выполняются из корня репозитория в PowerShell 7. Статический анализ использует Clang-Tidy и Clang-Query 18.1.8, заголовки Qt и OpenSSL из MSYS2 UCRT64 и заголовки NTL 11.6.0. Функциональные тесты используют GCC и Qt 6 из UCRT64.

```powershell
pwsh -NoProfile -File tools/run-sast.ps1 -NtlInclude 'C:/path/to/NTL/include'
pwsh -NoProfile -File tools/run-tests.ps1 -Coverage
```

Свежие результаты по умолчанию сохраняются в `build/`. На исходной версии функциональные тесты дают код завершения 1 из-за трёх ошибок обработки HEX. Итоговая версия завершается с кодом 0.

Для SCA требуется сохранённая сборка 3FA, соответствующие ей пакеты UCRT64, `objdump.exe` в PATH и комплект NTL с заголовками и `lib/libntl.a`. Этот же комплект NTL используется в тесте RSA. Проверка AddressSanitizer требует MSVC Build Tools с компонентом ASan.

```powershell
python tools/scan_components.py --build-dir 'C:/path/to/3FA/build-windows' --ntl-dir 'C:/path/to/NTL'
python tools/run_extra_tests.py asan
python tools/run_extra_tests.py rsa --ntl-dir 'C:/path/to/NTL'
```
