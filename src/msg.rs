//! Texts the helper and the engine produce for the user (reasons, notes, refusals) in English, and their
//! translation for the window. The helper sends the English template filled with its parameters; the window finds the
//! template in the table below and builds the sentence in the chosen language from the same parameters.
//!
//! A template has `{}` for a parameter that is shown as it is (a path, a name) and `{~}` for a parameter that is itself
//! one of these texts and is translated first. Text that matches no template stays in English, so a new message can
//! never break the window; the test `every_reason_the_code_produces_has_a_translation` fails for it instead.

use std::collections::HashMap;
use std::sync::Mutex;

/// (English template, Russian, Ukrainian)
pub const TABLE: &[(&str, &str, &str)] = &[
    // ── the folders of Wipely's own data, and saved sessions that cannot be trusted ──
    (r#"Wipely's data folder {} is not safe to use ({~}); nothing was changed. Fix or remove it as an administrator, then try again"#, r#"Папка данных Wipely {} небезопасна ({~}); ничего не изменено. Исправьте или удалите её от имени администратора и повторите"#, r#"Тека даних Wipely {} небезпечна ({~}); нічого не змінено. Виправте або видаліть її від імені адміністратора й повторіть"#),
    (r#"it is a link, which is never followed"#, "это ссылка, а по ссылкам Wipely не идёт", "це посилання, а за посиланнями Wipely не йде"),
    (r#"it is not a folder"#, "это не папка", "це не тека"),
    (r#"it is not a file"#, "это не файл", "це не файл"),
    (r#"it has several hard links"#, "у него несколько жёстких ссылок", "він має кілька жорстких посилань"),
    (r#"it is somewhere else than expected"#, "он находится не там, где должен", "він розташований не там, де має"),
    (r#"it cannot be opened (error {})"#, "его не удаётся открыть (ошибка {})", "його не вдається відкрити (помилка {})"),
    (r#"its permissions could not be set (error {})"#, "не удалось задать его права (ошибка {})", "не вдалося задати його права (помилка {})"),
    (r#"it cannot be found"#, "его не удаётся найти", "його не вдається знайти"),
    (r#"it cannot be created: {}"#, "его не удаётся создать: {}", "його не вдається створити: {}"),
    (r#"the folder above it does not exist"#, "папки выше нет", "теки вище немає"),
    (r#"its manifest cannot be read"#, "его манифест не читается", "його маніфест не читається"),
    (r#"its folder name does not match its manifest"#, "имя папки не совпадает с манифестом", "назва теки не збігається з маніфестом"),
    (r#"it could not be secured: {}"#, "его не удалось защитить: {}", "його не вдалося захистити: {}"),
    (r#"it was not made by the Wipely helper: its owner cannot be read"#, "он создан не помощником Wipely: владельца не удаётся прочитать", "його створено не помічником Wipely: власника не вдається прочитати"),
    (r#"it was not made by the Wipely helper: its folder is owned by {}"#, "он создан не помощником Wipely: владелец папки — {}", "його створено не помічником Wipely: власник теки — {}"),
    (r#"it was not made by the Wipely helper: its manifest is owned by {}"#, "он создан не помощником Wipely: владелец манифеста — {}", "його створено не помічником Wipely: власник маніфесту — {}"),
    (r#"this saved session is not trusted ({~}); it was not restored and not deleted"#, "этому сохранённому сеансу нельзя доверять ({~}); он не восстановлен и не удалён", "цьому збереженому сеансу не можна довіряти ({~}); його не відновлено й не видалено"),
    // ── scan: reasons of the leftover scanner ──
    (r#"the program's install folder"#, "папка установки программы", "тека встановлення програми"),
    (r#"the publisher's folder"#, "папка издателя", "тека видавця"),
    (r#"the publisher's folder, empty once this program is removed"#, "папка издателя, она опустеет после удаления этой программы", "тека видавця, вона спорожніє після видалення цієї програми"),
    (r#"{}\{} matches the publisher and the program name in {}"#, r#"{}\{} совпадает с издателем и названием программы в {}"#, r#"{}\{} збігається з видавцем і назвою програми в {}"#),
    (r#"the folder name matches the program name, in {}"#, "название папки совпадает с названием программы, в {}", "назва теки збігається з назвою програми, у {}"),
    (r#"the folder name matches the name of a Microsoft program, in {}"#, "название папки совпадает с названием программы Microsoft, в {}", "назва теки збігається з назвою програми Microsoft, у {}"),
    (r#"the folder name resembles the program name, in {}"#, "название папки похоже на название программы, в {}", "назва теки схожа на назву програми, у {}"),
    (r#"a loose name match, in {}"#, "неточное совпадение имени, в {}", "неточний збіг імені, у {}"),
    (r#"a temporary file or folder named like the program"#, "временный файл или папка с именем, похожим на название программы", "тимчасовий файл або тека з назвою, схожою на назву програми"),
    (r#"the shortcut points to {}"#, "ярлык указывает на {}", "ярлик вказує на {}"),
    (r#"the shortcut's target no longer exists ({})"#, "цель ярлыка больше не существует ({})", "ціль ярлика більше не існує ({})"),
    (r#"the start-menu folder "{}" only holds this program's shortcuts"#, r#"папка меню «Пуск» «{}» содержит только ярлыки этой программы"#, r#"тека меню «Пуск» «{}» містить лише ярлики цієї програми"#),
    (r#"the uninstall entry is still registered"#, "запись об удалении всё ещё зарегистрирована", "запис про видалення все ще зареєстровано"),
    (r#"an uninstall entry of a component inside the install folder"#, "запись об удалении компонента внутри папки установки", "запис про видалення компонента всередині теки встановлення"),
    (r#"registry key {}\{} matches the publisher and the program name"#, r#"ключ реестра {}\{} совпадает с издателем и названием программы"#, r#"ключ реєстру {}\{} збігається з видавцем і назвою програми"#),
    (r#"the publisher's registry key"#, "ключ реестра издателя", "ключ реєстру видавця"),
    (r#"the publisher's key, empty once this program is removed"#, "ключ издателя, он опустеет после удаления этой программы", "ключ видавця, він спорожніє після видалення цієї програми"),
    (r#"the key name matches the program name"#, "название ключа совпадает с названием программы", "назва ключа збігається з назвою програми"),
    (r#"the key name resembles the program name"#, "название ключа похоже на название программы", "назва ключа схожа на назву програми"),
    (r#"the App Paths entry points to {}"#, "запись App Paths указывает на {}", "запис App Paths вказує на {}"),
    (r#"an App Paths entry for this program's exe whose file is missing"#, "запись App Paths для exe этой программы, файла которого нет", "запис App Paths для exe цієї програми, файла якого немає"),
    (r#"the autostart value points to {}"#, "значение автозапуска указывает на {}", "значення автозапуску вказує на {}"),
    (r#"the startup on/off switch of the removed autostart value"#, "переключатель включения автозапуска удалённого значения", "перемикач вмикання автозапуску видаленого значення"),
    (r#"a shared-DLL counter for a file in the install folder"#, "счётчик общих DLL для файла в папке установки", "лічильник спільних DLL для файла в теці встановлення"),
    (r#"Windows Installer registration of this program's product code"#, "регистрация кода продукта этой программы в Windows Installer", "реєстрація коду продукту цієї програми у Windows Installer"),
    (r#"Windows Installer data of this program's product code"#, "данные Windows Installer для кода продукта этой программы", "дані Windows Installer для коду продукту цієї програми"),
    (r#"a firewall rule for {}"#, "правило брандмауэра для {}", "правило брандмауера для {}"),
    (r#"the ProgID's command points to {}"#, "команда ProgID указывает на {}", "команда ProgID вказує на {}"),
    (r#"the file type {} opens with the removed ProgID {}"#, "тип файлов {} открывается удалённым ProgID {}", "тип файлів {} відкривається видаленим ProgID {}"),
    (r#"the Applications entry runs {}"#, "запись Applications запускает {}", "запис Applications запускає {}"),
    (r#"a COM class served from {}"#, "класс COM, который обслуживает {}", "клас COM, який обслуговує {}"),
    (r#"a context-menu entry that runs {}"#, "пункт контекстного меню, запускающий {}", "пункт контекстного меню, що запускає {}"),
    (r#"a shell-extension handler of a removed COM class"#, "обработчик расширения оболочки удалённого класса COM", "обробник розширення оболонки видаленого класу COM"),
    (r#"a driver was found ({}); remove it with the vendor's tool or Device Manager"#, "найден драйвер ({}); удалите его средством производителя или через диспетчер устройств", "знайдено драйвер ({}); видаліть його засобом виробника або через диспетчер пристроїв"),
    (r#"the service runs {}"#, "служба запускает {}", "служба запускає {}"),
    (r#"a scheduled task runs a program from the install folder"#, "задача планировщика запускает программу из папки установки", "завдання планувальника запускає програму з теки встановлення"),
    (r#"the task's author and name match the program"#, "автор и название задачи совпадают с программой", "автор і назва завдання збігаються з програмою"),
    (r#"{~}; the name is similar to another installed program ("{}"), so it isn't removed automatically"#, r#"{~}; название похоже на другую установленную программу («{}»), поэтому оно не удаляется автоматически"#, r#"{~}; назва схожа на іншу встановлену програму («{}»), тому її не видаляють автоматично"#),
    (r#"{~} (shared with "{}", kept)"#, r#"{~} (общее с «{}», оставлено)"#, r#"{~} (спільне з «{}», залишено)"#),
    // ── scan: notes ──
    (r#"The recorded change list of a tracked install is used."#, "Используется записанный список изменений отслеживаемой установки.", "Використовується записаний список змін відстежуваного встановлення."),
    (r#"The install folder is protected ({}), so it is not offered."#, "Папка установки защищена ({}), поэтому она не предлагается.", "Тека встановлення захищена ({}), тому її не пропонують."),
    (r#"Scheduled tasks could not be read (administrator rights are needed)."#, "Не удалось прочитать задачи планировщика (нужны права администратора).", "Не вдалося прочитати завдання планувальника (потрібні права адміністратора)."),
    (r#"The tracked record could not be used: {}"#, "Запись отслеживания нельзя использовать: {}", "Запис відстеження не можна використати: {}"),
    (r#"Recorded by tracking ({})."#, "Записано отслеживанием ({}).", "Записано відстеженням ({})."),
    (r#"change journal"#, "журнал изменений", "журнал змін"),
    (r#"snapshot of the key folders"#, "снимок основных папок", "знімок основних тек"),
    // ── flow: notes and the restore point ──
    (r#"the Store package was removed"#, "пакет из Microsoft Store удалён", "пакет із Microsoft Store видалено"),
    (r#"the Store package could not be removed: {}"#, "пакет из Microsoft Store не удалось удалить: {}", "пакет із Microsoft Store не вдалося видалити: {}"),
    (r#"the uninstaller finished"#, "программа удаления завершилась", "програма видалення завершилась"),
    (r#"the uninstaller ended with code {}"#, "программа удаления завершилась с кодом {}", "програма видалення завершилась з кодом {}"),
    (r#"the uninstaller did not run: {}"#, "программа удаления не запустилась: {}", "програма видалення не запустилась: {}"),
    (r#"forced uninstall: the built-in uninstaller was skipped"#, "принудительное удаление: встроенная программа удаления пропущена", "примусове видалення: вбудовану програму видалення пропущено"),
    (r#"not requested"#, "не запрашивалась", "не запитувалась"),
    (r#"created (#{}, {})"#, "создана (№{}, {})", "створена (№{}, {})"),
    (r#"skipped: {}"#, "пропущена: {}", "пропущена: {}"),
    (r#"failed: {}"#, "не удалась: {}", "не вдалася: {}"),
    (r#"cancelled: no restore point was made"#, "отменено: точка восстановления не создана", "скасовано: точку відновлення не створено"),
    (r#"unexpected answer from the helper"#, "неожиданный ответ помощника", "несподівана відповідь помічника"),
    (r#"the entry has no registry key"#, "у записи нет ключа реестра", "у запису немає ключа реєстру"),
    (r#"no package name"#, "нет имени пакета", "немає імені пакета"),
    // ── tracking: what the record says about an item ──
    (r#"recorded by tracking: {~}"#, "записано отслеживанием: {~}", "записано відстеженням: {~}"),
    (r#"{~} (could not be tied to the installer)"#, "{~} (не удалось связать с установщиком)", "{~} (не вдалося пов'язати з інсталятором)"),
    (r#"created by the installer"#, "создано установщиком", "створено інсталятором"),
    (r#"changed by the installer"#, "изменено установщиком", "змінено інсталятором"),
    (r#"removed by the installer"#, "удалено установщиком", "видалено інсталятором"),
    (r#"existed before and was changed by the installer"#, "существовало раньше и изменено установщиком", "існувало раніше і змінено інсталятором"),
    (r#"registry key created by the installer"#, "ключ реестра создан установщиком", "ключ реєстру створено інсталятором"),
    (r#"registry key removed by the installer"#, "ключ реестра удалён установщиком", "ключ реєстру видалено інсталятором"),
    (r#"registry value created by the installer"#, "значение реестра создано установщиком", "значення реєстру створено інсталятором"),
    (r#"registry value changed by the installer"#, "значение реестра изменено установщиком", "значення реєстру змінено інсталятором"),
    (r#"registry value removed by the installer"#, "значение реестра удалено установщиком", "значення реєстру видалено інсталятором"),
    (r#"service created by the installer"#, "служба создана установщиком", "службу створено інсталятором"),
    (r#"scheduled task created by the installer"#, "задача планировщика создана установщиком", "завдання планувальника створено інсталятором"),
    (r#"driver installed by the installer"#, "драйвер установлен установщиком", "драйвер встановлено інсталятором"),
    (r#"protected: {~}"#, "защищено: {~}", "захищено: {~}"),
    (r#"a link is in the path (it leads to {}); nothing was moved"#, "по пути есть ссылка (она ведёт в {}); ничего не перемещено", "на шляху є посилання (воно веде до {}); нічого не переміщено"),
    (r#"the original folder is not where it was ({~}); the saved copy was kept"#, "исходная папка не там, где была ({~}); сохранённая копия оставлена", "початкова тека не там, де була ({~}); збережену копію залишено"),
    (r#"the original location is recorded under a link; it is not restored automatically"#, "исходное место записано через ссылку; автоматически оно не восстанавливается", "початкове місце записано через посилання; автоматично його не відновлюють"),
    (r#"a link is in the way at the original location"#, "на исходном месте стоит ссылка", "на початковому місці стоїть посилання"),
    (r#"the saved copy is outside the session folder"#, "сохранённая копия находится вне папки сеанса", "збережена копія розташована поза текою сеансу"),
    (r#"it is somewhere else than expected (a link in the path was changed)"#, "он не там, где ожидалось (ссылка в пути изменилась)", "він не там, де очікувалося (посилання на шляху змінилося)"),
    (r#"it changed from a file to a folder or back"#, "файл стал папкой или наоборот", "файл став текою або навпаки"),
    (r#"cannot resolve where it is"#, "не удалось определить, где он находится", "не вдалося визначити, де він розташований"),
    (r#"the folder is not where it was when the item was saved"#, "папка не там, где была при сохранении элемента", "тека не там, де була під час збереження елемента"),
    (r#"the existing file has more than one hard link"#, "у существующего файла больше одной жёсткой ссылки", "в наявного файла більше однієї жорсткої посилання"),
    (r#"{} file(s) could not be copied and stayed in place: {}"#, "{} файл(ов) не удалось скопировать, они остались на месте: {}", "{} файл(ів) не вдалося скопіювати, вони залишилися на місці: {}"),
    (r#"{} file(s) are in use and stayed in place: {}. Close the program and try again"#, "{} файл(ов) используется, они остались на месте: {}. Закройте программу и повторите", "{} файл(ів) використовується, вони залишилися на місці: {}. Закрийте програму й повторіть"),
    (r#"some files are in use; they will be removed at the next restart"#, "часть файлов используется; они будут удалены при следующей перезагрузке", "частину файлів використовується; їх буде видалено під час наступного перезавантаження"),
    (r#"{~} (in use by {})"#, "{~} (используется: {})", "{~} (використовується: {})"),
    (r#"{~}; {~}"#, "{~}; {~}", "{~}; {~}"),
    (r#"it is a link; links are never followed or removed"#, "это ссылка; по ссылкам не переходят и их не удаляют", "це посилання; за посиланнями не переходять і їх не видаляють"),
    (r#"it existed before the install, so it is kept"#, "оно существовало до установки, поэтому остаётся", "воно існувало до встановлення, тому залишається"),
    (r#"it is not what the install created"#, "это не то, что создала установка", "це не те, що створило встановлення"),
    (r#"the installer removed it; it is not brought back"#, "установщик удалил это; обратно оно не возвращается", "інсталятор видалив це; назад воно не повертається"),
    (r#"changed since the install, so it is kept"#, "изменено после установки, поэтому остаётся", "змінено після встановлення, тому залишається"),
    (r#"changed since the install, so it is not selected"#, "изменено после установки, поэтому не отмечено", "змінено після встановлення, тому не позначено"),
    (r#"it holds files that appeared after the install, so it is not selected"#, "в нём есть файлы, появившиеся после установки, поэтому оно не отмечено", "у ньому є файли, що з'явилися після встановлення, тому його не позначено"),
    (r#"it also holds things this install did not create, so only the recorded parts are removed and the folder stays"#, "в нём есть и то, что эта установка не создавала, поэтому удаляются только записанные части, а папка остаётся", "у ньому є й те, чого це встановлення не створювало, тому видаляються лише записані частини, а тека залишається"),
    (r#"it also holds things this install did not create, so only the recorded parts are removed and the key stays"#, "в нём есть и то, что эта установка не создавала, поэтому удаляются только записанные части, а ключ остаётся", "у ньому є й те, чого це встановлення не створювало, тому видаляються лише записані частини, а ключ залишається"),
    (r#"it holds only things this install did not create, so it is kept"#, "в нём только то, что эта установка не создавала, поэтому оно остаётся", "у ньому лише те, чого це встановлення не створювало, тому воно залишається"),
    (r#"the record cannot show what else the folder holds, so it is not selected"#, "запись не показывает, что ещё лежит в папке, поэтому она не отмечена", "запис не показує, що ще лежить у теці, тому її не позначено"),
    (r#"the record cannot show what else the key holds, so it is not selected"#, "запись не показывает, что ещё есть в ключе, поэтому он не отмечен", "запис не показує, що ще є в ключі, тому його не позначено"),
    (r#"it is set back to the value from before"#, "значение возвращается к тому, что было до установки", "значення повертається до того, що було до встановлення"),
    (r#"drivers are listed only, never removed"#, "драйверы только показываются, их никогда не удаляют", "драйвери лише показуються, їх ніколи не видаляють"),
    (r#"it holds files that appeared after the install"#, "в нём есть файлы, появившиеся после установки", "у ньому є файли, що з'явилися після встановлення"),
    // ── tracker: attribution and notes ──
    (r#"inside a folder the installer registered"#, "внутри папки, которую зарегистрировал установщик", "усередині теки, яку зареєстрував інсталятор"),
    (r#"a shortcut created during the install"#, "ярлык, созданный во время установки", "ярлик, створений під час встановлення"),
    (r#"a new folder in a program location"#, "новая папка в месте установки программ", "нова тека в місці встановлення програм"),
    (r#"a new folder created during the session"#, "новая папка, созданная за время сеанса", "нова тека, створена за час сеансу"),
    (r#"could not be tied to the installer"#, "не удалось связать с установщиком", "не вдалося пов'язати з інсталятором"),
    (r#"refers to a folder the installer registered"#, "ссылается на папку, которую зарегистрировал установщик", "посилається на теку, яку зареєстрував інсталятор"),
    (r#"the program's own uninstall entry"#, "собственная запись программы об удалении", "власний запис програми про видалення"),
    (r#"a new key under Software"#, "новый ключ в Software", "новий ключ у Software"),
    (r#"a new service key"#, "новый ключ службы", "новий ключ служби"),
    (r#"service; {~}"#, "служба; {~}", "служба; {~}"),
    (r#"firewall rule; {~}"#, "правило брандмауэра; {~}", "правило брандмауера; {~}"),
    (r#"existed before; {~}"#, "существовало раньше; {~}", "існувало раніше; {~}"),
    (r#"removed by the installer; listed only"#, "удалено установщиком; только в списке", "видалено інсталятором; лише у списку"),
    (r#"runs a program in a folder the installer registered"#, "запускает программу из папки, которую зарегистрировал установщик", "запускає програму з теки, яку зареєстрував інсталятор"),
    (r#"a scheduled task created during the install"#, "задача планировщика, созданная во время установки", "завдання планувальника, створене під час встановлення"),
    (r#"{} large registry values changed; they are not listed because their old value is not kept."#, "Изменено больших значений реестра: {}. Они не показаны, потому что их старые значения не сохраняются.", "Змінено великих значень реєстру: {}. Їх не показано, бо їхні старі значення не зберігаються."),
    (r#"{} files were created below the recorded folders and are covered by them."#, "Файлов, созданных внутри записанных папок: {}. Они входят в эти папки.", "Файлів, створених усередині записаних тек: {}. Вони входять до цих тек."),
    (r#"The change journal of drive {}: is switched off, so a snapshot of the key folders is used for files instead. It can miss changes outside those folders."#, "Журнал изменений диска {}: выключен, поэтому для файлов используется снимок основных папок. Он может пропустить изменения вне этих папок.", "Журнал змін диска {}: вимкнено, тому для файлів використовується знімок основних тек. Він може пропустити зміни поза цими теками."),
    (r#"The change journal of drive {}: could not be used ({}), so a snapshot of the key folders is used for files instead."#, "Журнал изменений диска {}: нельзя использовать ({}), поэтому для файлов используется снимок основных папок.", "Журнал змін диска {}: не можна використати ({}), тому для файлів використовується знімок основних тек."),
    (r#"The change journal wrapped during the session, so the file list may be incomplete."#, "Журнал изменений переполнился во время сеанса, поэтому список файлов может быть неполным.", "Журнал змін переповнився під час сеансу, тому список файлів може бути неповним."),
    (r#"The file and registry logs do not say which program made a change. Changes that could not be tied to the installer are marked Low and are not selected."#, "Журналы файлов и реестра не говорят, какая программа сделала изменение. Изменения, которые не удалось связать с установщиком, помечены как «Низкая» и не отмечены.", "Журнали файлів і реєстру не кажуть, яка програма зробила зміну. Зміни, які не вдалося пов'язати з інсталятором, позначено як «Низька» і не позначено."),
    (r#"The change journal of drive {}: was recreated, so its files are not available."#, "Журнал изменений диска {}: был создан заново, поэтому его файлы недоступны.", "Журнал змін диска {}: було створено заново, тому його файли недоступні."),
    (r#"The session was interrupted, so only files could be recovered."#, "Сеанс был прерван, поэтому удалось восстановить только файлы.", "Сеанс було перервано, тому вдалося відновити лише файли."),
    // ── protect: why something is refused ──
    (r#"unexpanded environment variable"#, "неразвёрнутая переменная среды", "нерозгорнута змінна середовища"),
    (r#"network path"#, "сетевой путь", "мережевий шлях"),
    (r#"network or device path"#, "сетевой путь или путь устройства", "мережевий шлях або шлях пристрою"),
    (r#"not an absolute drive path"#, "это не полный путь на диске", "це не повний шлях на диску"),
    (r#"drive-relative path"#, "путь относительно диска", "шлях відносно диска"),
    (r#"path escapes the drive root"#, "путь выходит за корень диска", "шлях виходить за корінь диска"),
    (r#"invalid characters in path"#, "недопустимые символы в пути", "недопустимі символи в шляху"),
    (r#"component made of dots or spaces"#, "часть пути из точек или пробелов", "частина шляху з крапок або пробілів"),
    (r#"an 8.3 short name that cannot be resolved"#, "короткое имя 8.3, которое не удаётся раскрыть", "коротке ім'я 8.3, яке не вдається розкрити"),
    (r#"an 8.3 short name in the real location"#, "короткое имя 8.3 в реальном расположении", "коротке ім'я 8.3 у реальному розташуванні"),
    (r#"empty path"#, "пустой путь", "порожній шлях"),
    (r#"a drive root"#, "корень диска", "корінь диска"),
    (r#"a folder Wipely protects (its own data or a profile root)"#, "папка, которую Wipely защищает (его собственные данные или корень профиля)", "тека, яку Wipely захищає (його власні дані або корінь профілю)"),
    (r#"the Windows folder"#, "папка Windows", "тека Windows"),
    (r#"a system folder"#, "системная папка", "системна тека"),
    (r#"a system file"#, "системный файл", "системний файл"),
    (r#"a synced folder"#, "синхронизируемая папка", "тека, що синхронізується"),
    (r#"a program root folder"#, "корневая папка программ", "коренева тека програм"),
    (r#"a shared, system or security folder"#, "общая, системная папка или папка безопасности", "спільна, системна тека або тека безпеки"),
    (r#"a Windows component folder"#, "папка компонента Windows", "тека компонента Windows"),
    (r#"the Users folder"#, "папка Users", "тека Users"),
    (r#"a profile root"#, "корень профиля", "корінь профілю"),
    (r#"a profile system file or the AppData root"#, "системный файл профиля или корень AppData", "системний файл профілю або корінь AppData"),
    (r#"a user folder"#, "папка пользователя", "тека користувача"),
    (r#"a Public profile folder"#, "папка общего профиля", "тека загального профілю"),
    (r#"a file on the desktop that is not a shortcut zone"#, "файл на рабочем столе вне зоны ярлыков", "файл на робочому столі поза зоною ярликів"),
    (r#"the user's own files"#, "личные файлы пользователя", "особисті файли користувача"),
    (r#"an AppData root"#, "корень AppData", "корінь AppData"),
    (r#"the Temp root"#, "корень Temp", "корінь Temp"),
    (r#"the per-user programs root"#, "корневая папка программ пользователя", "коренева тека програм користувача"),
    (r#"relative registry path"#, "относительный путь реестра", "відносний шлях реєстру"),
    (r#"a registry hive root"#, "корень куста реестра", "корінь куща реєстру"),
    (r#"not a supported key"#, "неподдерживаемый ключ", "непідтримуваний ключ"),
    (r#"a core or security service"#, "основная служба или служба безопасности", "основна служба або служба безпеки"),
    (r#"HKLM\SYSTEM is protected except a program's own service key"#, r#"HKLM\SYSTEM защищён, кроме ключа собственной службы программы"#, r#"HKLM\SYSTEM захищений, крім ключа власної служби програми"#),
    (r#"the SOFTWARE root"#, "корень SOFTWARE", "корінь SOFTWARE"),
    (r#"a shared vendor key"#, "общий ключ производителя", "спільний ключ виробника"),
    (r#"a security product key"#, "ключ программы безопасности", "ключ програми безпеки"),
    (r#"not a supported registry area"#, "неподдерживаемая область реестра", "непідтримувана область реєстру"),
    (r#"HKLM/HKCU Software\Microsoft is protected except the program's own entries"#, r#"HKLM/HKCU Software\Microsoft защищён, кроме собственных записей программы"#, r#"HKLM/HKCU Software\Microsoft захищений, крім власних записів програми"#),
    (r#"the Classes root"#, "корень Classes", "корінь Classes"),
    (r#"a generic shell class"#, "общий класс оболочки", "загальний клас оболонки"),
    (r#"the Applications root"#, "корень Applications", "корінь Applications"),
    (r#"a COM registration root"#, "корень регистрации COM", "корінь реєстрації COM"),
    (r#"the Installer registration root"#, "корень регистрации Installer", "корінь реєстрації Installer"),
    (r#"a system class"#, "системный класс", "системний клас"),
    (r#"a system file extension"#, "системное расширение файла", "системне розширення файла"),
    (r#"a user-data file extension"#, "расширение файлов с данными пользователя", "розширення файлів з даними користувача"),
    (r#"a Windows class"#, "класс Windows", "клас Windows"),
    (r#"the default value"#, "значение по умолчанию", "значення за замовчуванням"),
    (r#"invalid service name"#, "недопустимое имя службы", "недопустиме ім'я служби"),
    // ── cleaner: refusals and notes ──
    (r#"not an allowed Windows folder"#, "недопустимая папка Windows", "недопустима тека Windows"),
    (r#"contains the Windows folder"#, "содержит папку Windows", "містить теку Windows"),
    (r#"it contains the profile or a base folder"#, "содержит профиль или базовую папку", "містить профіль або базову теку"),
    (r#"Program Files"#, "Program Files", "Program Files"),
    (r#"a shared vendor folder"#, "общая папка производителя", "спільна тека виробника"),
    (r#"too close to the profile root"#, "слишком близко к корню профиля", "занадто близько до кореня профілю"),
    (r#"too close to ProgramData"#, "слишком близко к ProgramData", "занадто близько до ProgramData"),
    (r#"outside every allowed area"#, "вне всех разрешённых областей", "поза всіма дозволеними областями"),
    (r#"Wipely's own folder"#, "собственная папка Wipely", "власна тека Wipely"),
    (r#"the folder is a link"#, "папка является ссылкой", "тека є посиланням"),
    (r#"resolves to a protected place ({~})"#, "указывает на защищённое место ({~})", "вказує на захищене місце ({~})"),
    (r#"the profile is a drive root"#, "профиль — это корень диска", "профіль — це корінь диска"),
    (r#"{} is outside the profile"#, "{} вне профиля", "{} поза профілем"),
    (r#"TEMP is outside the profile"#, "TEMP вне профиля", "TEMP поза профілем"),
    (r#"{} is running, so its cache was left alone"#, "{} запущена, поэтому её кэш не тронут", "{} запущена, тому її кеш не чіпали"),
    (r#"a folder was refused: {~}"#, "папка отклонена: {~}", "теку відхилено: {~}"),
    (r#"this category is not cleaned by deleting files"#, "эта категория очищается не удалением файлов", "ця категорія очищається не видаленням файлів"),
    (r#"that folder does not belong to the category"#, "эта папка не относится к категории", "ця тека не належить до категорії"),
    (r#"excluded folder"#, "исключённая папка", "виключена тека"),
    (r#"root is a link"#, "корень — ссылка", "корінь — посилання"),
    (r#"already gone"#, "уже удалено", "уже видалено"),
    (r#"link"#, "ссылка", "посилання"),
    (r#"in use"#, "используется", "використовується"),
    (r#"not allowed"#, "не разрешено", "не дозволено"),
    (r#"cannot read the file"#, "не удаётся прочитать файл", "не вдається прочитати файл"),
    (r#"not a file"#, "не файл", "не файл"),
    (r#"resolves outside the category"#, "указывает за пределы категории", "вказує поза межі категорії"),
    (r#"no longer matches the rule"#, "больше не подходит под правило", "більше не відповідає правилу"),
    (r#"in use or not allowed"#, "используется или не разрешено", "використовується або не дозволено"),
    // ── engine: notes of an item ──
    (r#"already removed by the uninstaller"#, "уже удалено программой удаления", "уже видалено програмою видалення"),
    (r#"the key no longer exists (removed together with a mirrored key)"#, "ключа больше нет (удалён вместе с зеркальным ключом)", "ключа більше немає (видалено разом із дзеркальним ключем)"),
    (r#"the value no longer exists"#, "значения больше нет", "значення більше немає"),
    (r#"it no longer exists"#, "его больше нет", "його більше немає"),
    (r#"the original path exists again"#, "исходный путь снова существует", "початковий шлях знову існує"),
    (r#"changed since the install"#, "изменено после установки", "змінено після встановлення"),
    (r#"cannot open it: {}"#, "не удаётся открыть: {}", "не вдається відкрити: {}"),
    (r#"it points somewhere else than recorded (a link in the path)"#, "он указывает не туда, где записано (ссылка в пути)", "він вказує не туди, де записано (посилання в шляху)"),
    (r#"the value from before the install was restored (the changed one is in the undo copy)"#, "возвращено значение, которое было до установки (изменённое сохранено в копии для отмены)", "повернуто значення, яке було до встановлення (змінене збережено в копії для скасування)"),
    (r#"the records folder cannot be read: {}"#, "папку записей не удаётся прочитать: {}", "теку записів не вдається прочитати: {}"),
    (r#"the records folder cannot be used: {}"#,"папка записей недоступна: {}", "тека записів недоступна: {}"),
    (r#"cannot save the session file: {}"#, "не удаётся сохранить файл сеанса: {}", "не вдається зберегти файл сеансу: {}"),
    (r#"the session file is not usable"#, "файл сеанса непригоден", "файл сеансу непридатний"),
    (r#"the installer could not be started: {}"#, "установщик не удалось запустить: {}", "інсталятор не вдалося запустити: {}"),
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum L {
    Ru,
    Uk,
}

struct Tpl {
    lits: Vec<String>,
    /// For every parameter between two literals: is it translated itself?
    rec: Vec<bool>,
}

fn parse(t: &str) -> Tpl {
    let mut lits = vec![String::new()];
    let mut rec = Vec::new();
    let mut rest = t;
    loop {
        let a = rest.find("{}");
        let b = rest.find("{~}");
        let (pos, len, r) = match (a, b) {
            (None, None) => break,
            (Some(a), None) => (a, 2, false),
            (None, Some(b)) => (b, 3, true),
            (Some(a), Some(b)) => if a < b { (a, 2, false) } else { (b, 3, true) },
        };
        lits.last_mut().unwrap().push_str(&rest[..pos]);
        lits.push(String::new());
        rec.push(r);
        rest = &rest[pos + len..];
    }
    lits.last_mut().unwrap().push_str(rest);
    Tpl { lits, rec }
}

/// The parameters of `text` if it fits the template.
fn fit<'a>(t: &Tpl, text: &'a str) -> Option<Vec<&'a str>> {
    let first = &t.lits[0];
    let last = &t.lits[t.lits.len() - 1];
    if t.lits.len() == 1 {
        return (text == first).then(Vec::new);
    }
    if !text.starts_with(first.as_str()) || text.len() < first.len() + last.len() || !text.ends_with(last.as_str()) {
        return None;
    }
    let end = text.len() - last.len();
    let mut pos = first.len();
    let mut out = Vec::new();
    for i in 1..t.lits.len() - 1 {
        let lit = &t.lits[i];
        let at = text[pos..end].find(lit.as_str())? + pos;
        out.push(&text[pos..at]);
        pos = at + lit.len();
    }
    out.push(&text[pos..end]);
    Some(out)
}

fn fill(tpl: &str, params: &[String]) -> String {
    let mut out = String::new();
    let mut rest = tpl;
    let mut i = 0;
    loop {
        let a = rest.find("{}");
        let b = rest.find("{~}");
        let (pos, len) = match (a, b) {
            (None, None) => break,
            (Some(a), None) => (a, 2),
            (None, Some(b)) => (b, 3),
            (Some(a), Some(b)) => if a < b { (a, 2) } else { (b, 3) },
        };
        out.push_str(&rest[..pos]);
        out.push_str(params.get(i).map(|s| s.as_str()).unwrap_or(""));
        i += 1;
        rest = &rest[pos + len..];
    }
    out.push_str(rest);
    out
}

struct Compiled {
    tpl: Tpl,
    ru: &'static str,
    uk: &'static str,
    weight: usize,
}

fn compiled() -> &'static Vec<Compiled> {
    static C: std::sync::OnceLock<Vec<Compiled>> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let mut v: Vec<Compiled> = TABLE.iter().map(|(en, ru, uk)| {
            let tpl = parse(en);
            let weight = tpl.lits.iter().map(|l| l.len()).sum();
            Compiled { tpl, ru, uk, weight }
        }).collect();
        v.sort_by(|a, b| b.weight.cmp(&a.weight));
        v
    })
}

fn lang(code: &str) -> Option<L> {
    match code {
        "ru" => Some(L::Ru),
        "uk" => Some(L::Uk),
        _ => None,
    }
}

fn tr_whole(text: &str, l: L) -> Option<String> {
    for c in compiled() {
        let Some(params) = fit(&c.tpl, text) else { continue };
        let ps: Vec<String> = params.iter().enumerate().map(|(i, p)| if c.tpl.rec.get(i).copied().unwrap_or(false) { tr_text(p, l) } else { p.to_string() }).collect();
        return Some(fill(if l == L::Ru { c.ru } else { c.uk }, &ps));
    }
    None
}

fn tr_text(text: &str, l: L) -> String {
    if let Some(s) = tr_whole(text, l) {
        return s;
    }
    if text.contains("; ") {
        let parts: Vec<&str> = text.split("; ").collect();
        let done: Vec<Option<String>> = parts.iter().map(|p| tr_whole(p, l)).collect();
        if done.iter().any(|d| d.is_some()) {
            return parts.iter().zip(done).map(|(p, d)| d.unwrap_or_else(|| p.to_string())).collect::<Vec<_>>().join("; ");
        }
    }
    text.to_string()
}

/// `text` in the language `code` (`en`, `ru`, `uk`). Text that is not in the table stays as it is.
pub fn tr(text: &str, code: &str) -> String {
    let Some(l) = lang(code) else { return text.to_string() };
    static CACHE: Mutex<Option<HashMap<(L, String), String>>> = Mutex::new(None);
    if let Ok(mut g) = CACHE.lock() {
        let map = g.get_or_insert_with(HashMap::new);
        if let Some(v) = map.get(&(l, text.to_string())) {
            return v.clone();
        }
        let v = tr_text(text, l);
        if map.len() > 4000 {
            map.clear();
        }
        map.insert((l, text.to_string()), v.clone());
        return v;
    }
    tr_text(text, l)
}

/// Is this English text covered by the table (whole or by its `; `-separated parts)?
pub fn known(text: &str) -> bool {
    tr_whole(text, L::Ru).is_some() || (text.contains("; ") && text.split("; ").all(|p| tr_whole(p, L::Ru).is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots(s: &str) -> usize {
        s.matches("{}").count() + s.matches("{~}").count()
    }

    #[test]
    fn the_table_is_consistent() {
        let mut seen = std::collections::HashSet::new();
        for (en, ru, uk) in TABLE {
            assert!(seen.insert(*en), "duplicate: {}", en);
            assert_eq!(slots(en), slots(ru), "ru placeholders: {}", en);
            assert_eq!(slots(en), slots(uk), "uk placeholders: {}", en);
            assert!(!ru.is_empty() && !uk.is_empty());
        }
    }

    #[test]
    fn templates_fill_and_nest() {
        assert_eq!(tr("the shortcut points to C:\\x\\a.exe", "ru"), "ярлык указывает на C:\\x\\a.exe");
        assert_eq!(tr("the shortcut points to C:\\x\\a.exe", "en"), "the shortcut points to C:\\x\\a.exe");
        assert_eq!(tr("a firewall rule for C:\\x", "uk"), "правило брандмауера для C:\\x");
        // A nested text and a suffix.
        assert_eq!(tr("a firewall rule for C:\\x (shared with \"Other\", kept)", "ru"), "правило брандмауэра для C:\\x (общее с «Other», оставлено)");
        // `; ` parts of a tracked reason.
        let t = "recorded by tracking: created by the installer (could not be tied to the installer); protected: a system folder";
        assert_eq!(tr(t, "ru"), "записано отслеживанием: создано установщиком (не удалось связать с установщиком); защищено: системная папка");
        // Unknown text is left alone.
        assert_eq!(tr("something new", "ru"), "something new");
        // The longest template wins.
        assert_eq!(tr("the folder name matches the program name, in ProgramData", "ru"), "название папки совпадает с названием программы, в ProgramData");
    }

    /// Every reason the code can produce is in the table: the literals are read from the sources.
    #[test]
    fn every_reason_the_code_produces_has_a_translation() {
        fn literals(line: &str) -> Vec<String> {
            let mut out = Vec::new();
            let b: Vec<char> = line.chars().collect();
            let mut i = 0;
            while i < b.len() {
                if b[i] == '"' && (i == 0 || b[i - 1] != '\'') {
                    let mut s = String::new();
                    i += 1;
                    while i < b.len() && b[i] != '"' {
                        if b[i] == '\\' && i + 1 < b.len() {
                            s.push(b[i + 1]);
                            i += 2;
                        } else {
                            s.push(b[i]);
                            i += 1;
                        }
                    }
                    out.push(s);
                }
                i += 1;
            }
            out
        }
        fn sample(s: &str) -> String {
            let mut t = s.to_string();
            for p in ["{:?}", "{}"] {
                t = t.replace(p, "X");
            }
            t
        }
        let mut missing = Vec::new();
        let mut checked = 0usize;
        let mut check = |file: &str, src: &str, marks: &[&str], last_only: bool| {
            for line in src.lines() {
                let t = line.trim();
                if t.starts_with("//") || !marks.iter().any(|m| t.contains(m)) || t.contains("assert") {
                    continue;
                }
                let lits = literals(line);
                let picked: Vec<&String> = if last_only { lits.last().into_iter().collect() } else { lits.iter().collect() };
                for l in picked {
                    if !l.contains(' ') && !l.chars().all(|c| c.is_alphabetic()) || l.len() < 3 {
                        continue;
                    }
                    let s = sample(l);
                    checked += 1;
                    if !known(&s) {
                        missing.push(format!("{}: {}", file, l));
                    }
                }
            }
        };
        // Scanner reasons: the last literal of a `cx.add(...)` call, plus the name-match texts.
        check("scan.rs", include_str!("scan.rs"), &["cx.add(Kind"], true);
        check("scan.rs notes", include_str!("scan.rs"), &["cx.notes.push("], false);
        check("scan.rs why", include_str!("scan.rs"), &["Confidence::Medium, format!(\"the folder name", "Confidence::Low, format!(\"the folder name", "Confidence::Low, format!(\"a loose"], true);
        check("protect.rs", include_str!("protect.rs"), &["return Err(\"", "Err(\"HKLM", "=> Err(\""], false);
        check("tracking.rs", include_str!("tracking.rs"), &["rec(\"", "keep(it, \"", "return Some(keep(it, \"", "Change::Created => \"", "Change::Modified => \"", "Change::Deleted => \""], false);
        check("tracker.rs", include_str!("tracker.rs"), &["return (Confidence::", "notes.push("], false);
        check("tracker.rs scan", include_str!("tracker.rs"), &["(Confidence::High, \"", "(Confidence::Medium, \""], false);
        assert!(checked > 120, "the test looked at {} texts only", checked);
        assert!(missing.is_empty(), "no translation for:\n{}", missing.join("\n"));
    }

    #[test]
    fn quarantine_notes_are_translated() {
        let n = "2 file(s) are in use and stayed in place: a.dll, b.dll. Close the program and try again (in use by Foo.exe)";
        let r = tr(n, "ru");
        assert!(r.contains("Закройте программу") && r.contains("Foo.exe") && !r.contains("stayed"), "{}", r);
        let m = "the original folder is not where it was (it is a link; links are never followed or removed); the saved copy was kept";
        assert!(!tr(m, "uk").contains("saved copy"), "{}", tr(m, "uk"));
    }
}
