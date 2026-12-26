; NSIS installer hooks for ProxyHydra (бинарник исторически dpi_gui.exe).
; Перед копированием/удалением файлов гасим запущенное приложение и обход,
; иначе winws.exe/winws2.exe и загруженная служба WinDivert держат
; bin/WinDivert64.sys заблокированным и установщик падает с "Error opening file for writing".

!macro StopDpiGui
  DetailPrint "Останавливаем DPI_GUI и WinDivert..."
  nsExec::Exec 'taskkill /F /IM winws.exe /T'
  nsExec::Exec 'taskkill /F /IM winws2.exe /T'
  nsExec::Exec 'taskkill /F /IM dpi_gui.exe /T'
  ; Останавливаем службу драйвера WinDivert (имя зависит от версии winws)
  nsExec::Exec 'sc stop WinDivert'
  nsExec::Exec 'sc stop WinDivert1.4'
  nsExec::Exec 'sc stop windivert'
  ; Даём ядру время выгрузить драйвер и освободить .sys
  Sleep 1500
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro StopDpiGui
!macroend

!macro NSIS_HOOK_POSTINSTALL
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro StopDpiGui
  ; Задача автозапуска удаляется ТОЛЬКО при реальной деинсталляции.
  ; ПРОВЕРЕННЫЙ ФАКТ: NSIS_HOOK_PREUNINSTALL вызывается и при тихом
  ; автообновлении (upgrade поверх старой версии):
  ;  1) tauri-plugin-updater запускает NSIS-установщик с /UPDATE
  ;     (tauri-plugin-updater-2.10.1/src/updater.rs:812 —
  ;     chain(once(OsStr::new("/UPDATE"))));
  ;  2) шаблон tauri-bundler installer.nsi при переустановке вызывает старый
  ;     uninstaller с доп. флагом: StrCpy $UninstallCommand
  ;     "$UninstallCommand /UPDATE" (шаблон зашит в
  ;     node_modules/@tauri-apps/cli-win32-x64-msvc@2.13.0, cli.win32-x64-msvc.node);
  ;  3) un.onInit парсит /UPDATE в $UpdateMode=1, а Section Uninstall
  ;     начинается с !insertmacro NSIS_HOOK_PREUNINSTALL.
  ; Поэтому гейт по $UpdateMode: при апгрейде автозапуск не сбрасываем,
  ; иначе каждое автообновление отключало бы автозапуск пользователю.
  ${If} $UpdateMode <> 1
    DetailPrint "Удаляем задачу автозапуска ProxyHydra (если есть)..."
    nsExec::Exec 'schtasks /Delete /TN "ProxyHydra Autostart" /F'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
