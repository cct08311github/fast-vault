//! What each page consists of.

use fast_ui::icons::Icon;
use fast_ui::paint::Font;
use fast_ui::widgets::{ButtonKind as B, CardKind};
use vault_core::import::Encoding;
use vault_core::kdf::KdfParams;
use vault_core::meta::Id;
use vault_core::vault::{ChangeKind, Vault};
use vault_flow::{Copy, Error, Place, Session};

use crate::app::{
    Act, Alert, App, Candidate, Editor, Field, ImportPage, Now, Other, Page, Reveal, Screen, Slot,
    icon_for,
};
use crate::form::{Part as P, Shown, Tone, act, card};
use crate::words;

type Part = P<Act, Slot>;

fn title(text: impl Into<String>) -> Part {
    P::Text(text.into(), Font::Title, Tone::Plain)
}

fn text(text: impl Into<String>) -> Part {
    P::Text(text.into(), Font::Body, Tone::Plain)
}

fn dim(text: impl Into<String>) -> Part {
    P::Text(text.into(), Font::Body, Tone::Dim)
}

/// The button that shows a secret, or hides it again.
fn reveal(what: Act, on: bool) -> crate::form::Do<Act> {
    act(what, if on { "隱藏" } else { "顯示" }, B::Normal)
}

/// Beside a box with a secret.
fn show(app: &App, slot: Slot) -> crate::form::Do<Act> {
    let on = app.reveal() == Some(Reveal::Typed(slot));
    reveal(Act::ShowTyped(slot), on)
}

fn copy_typed(slot: Slot) -> crate::form::Do<Act> {
    act(Act::CopyTyped(slot), "複製", B::Normal)
}

/// What a new master password has to be.
fn rule() -> Part {
    dim(
        "可以自己取，至少 8 個字，不限定要有大小寫或符號，只是不能太容易猜到。檔案萬一外流，越長越難被猜出；也可以用「產生一組」，抄在紙上直到記住為止。",
    )
}

pub fn parts(app: &App) -> Vec<Part> {
    let mut parts = match (&app.screen, &app.page) {
        (Screen::Looking, _) => vec![title("FastVault"), dim("正在讀取保險箱…")],
        (Screen::Stuck(e), _) => vec![
            title(match e {
                Error::Unread => "較新的內容讀不到",
                _ => "保險箱的資料夾讀不到",
            }),
            text(match e {
                Error::Files(vault_store::Error::Disk(
                    vault_store::disk::DiskError::Redirected,
                )) => words::describe(e),
                Error::Files(_) if app.layout.second.is_some() => format!(
                    "{}請重新連接第二個備份位置，並確認本機和該位置的讀取權限後再試。",
                    words::describe(e)
                ),
                _ => words::describe(e),
            }),
            P::Buttons(match e {
                Error::Unread => vec![
                    act(Act::Look, "再試一次", B::Primary),
                    act(Act::LookPast, "先開舊的那份", B::Normal),
                ],
                _ => vec![act(Act::Look, "再試一次", B::Primary)],
            }),
        ],
        (Screen::New, _) => new_vault(app),
        (
            Screen::Gate {
                candidate: Some(c),
                copies,
                pick,
                ..
            },
            _,
        ) => confirm(app, c, copies, pick.is_some()),
        (
            Screen::Gate {
                copies,
                choose,
                pick,
                by_code,
                ..
            },
            _,
        ) => gate(app, copies, *choose, *pick, *by_code),
        (Screen::Main, Page::Entry) => entry(app),
        (Screen::Main, Page::Edit(editor)) => edit(app, editor),
        (Screen::Main, Page::History { entry, shown }) => history(app, entry, *shown),
        (Screen::Main, Page::Drafts) => drafts(app),
        (Screen::Main, Page::Code(code)) => match code {
            Some(code) => vec![
                title("把復原碼抄在紙上"),
                text(
                    "這組復原碼只顯示這一次，程式不會留下它。忘記主密碼時，要用它搭配備份資料夾裡的復原檔才打得開。",
                ),
                P::Code(code.code.clone()),
                dim(format!("復原檔：{}", code.file_name)),
                P::Buttons(vec![
                    act(Act::PrintCode, "列印", B::Normal),
                    act(Act::CopyCode, "複製", B::Normal),
                ]),
                dim("不要和保險箱檔案或備份放在同一個地方。"),
                dim("列印前請留意，印表機可能留有紀錄。"),
                P::Gap(8.0),
                P::Input(Slot::CodeEnd),
                P::Buttons(vec![
                    show(app, Slot::CodeEnd),
                    act(Act::ConfirmCode, "我抄好了", B::Primary),
                    act(Act::Cancel, "以後再做", B::Normal),
                ]),
            ],
            None => vec![
                title("建立復原碼"),
                text(
                    "沒有主密碼也沒有復原碼，就永遠打不開保險箱，任何人都幫不上忙。請建立一組復原碼，抄在紙上收好。",
                ),
                dim("建立新的一組並確認之後，同一個主密碼先前的復原碼就會失效。"),
                P::Input(Slot::Password),
                P::Buttons(vec![
                    act(Act::NewCode, "建立", B::Primary),
                    act(Act::Cancel, "取消", B::Normal),
                ]),
            ],
        },
        (Screen::Main, Page::Password { forced }) => password(app, *forced),
        (Screen::Main, Page::Backups(copies)) => {
            backups(app, copies.as_ref().map(|c| c.as_slice()))
        }
        (
            Screen::Main,
            Page::Other {
                from,
                vault,
                changes,
                needs_password,
            },
        ) => other(app, from, vault.as_deref(), changes, *needs_password),
        (Screen::Main, Page::Import(page)) => import(page),
        (Screen::Main, Page::Settings) => settings(app),
        (Screen::Main, Page::Group(_)) => vec![
            title("群組"),
            P::Input(Slot::GroupName),
            P::Buttons(vec![
                act(Act::RenameGroup, "改名", B::Primary),
                act(Act::Cancel, "取消", B::Normal),
            ]),
            P::Gap(16.0),
            dim("移到回收筒時，群組裡的項目會一起移過去，之後還能找回。"),
            P::Buttons(vec![
                act(Act::BinGroup, "群組移到回收筒", B::Danger).icon(Icon::Trash),
            ]),
        ],
    };
    if app.settings.temporary() {
        parts.insert(
            1.min(parts.len()),
            card(
                CardKind::Warning,
                "原本的設定讀不出來",
                app.settings.load_advice(),
                "",
                Vec::new(),
            ),
        );
    }
    if !app.drafts_written && !matches!(app.screen, Screen::Main) {
        parts.insert(
            1.min(parts.len()),
            card(
                CardKind::Warning,
                "有一筆草稿還沒寫入磁碟",
                "程式會繼續重試，寫完之前請不要關機。",
                "",
                Vec::new(),
            ),
        );
    }
    let said = app.problem.as_deref().map(|p| ("沒有完成", p));
    let asked = app.question.map(|q| ("請再確認一次", words::ask(q.ask)));
    for (title, body) in said.into_iter().chain(asked) {
        let at = 1.min(parts.len());
        parts.insert(at, card(CardKind::Error, title, body, "", Vec::new()));
    }
    if let Some(words) = app.busy {
        parts.push(dim(words));
    }
    if app.is_quitting() && app.waiting_for_drafts() {
        return vec![
            title("還不能結束"),
            text("有一筆沒完成的編輯寫不進磁碟，正在重試。請確認磁碟還有空間。"),
            P::Buttons(vec![act(Act::DropDrafts, "放棄這筆編輯並結束", B::Danger)]),
        ];
    }
    if app.is_quitting() {
        return vec![
            title("正在結束"),
            dim("正在寫完最後的內容，完成後會自動關閉。"),
        ];
    }
    parts
}

fn new_vault(app: &App) -> Vec<Part> {
    vec![
        title("建立保險箱"),
        text(
            "所有密碼都用一個主密碼加密，只存在這台電腦。請取一個只用在這裡的主密碼，不要和 Windows、筆記或任何網站相同。",
        ),
        P::Input(Slot::New),
        P::Buttons(vec![
            act(Act::SuggestPassword, "產生一組", B::Normal),
            show(app, Slot::New),
            copy_typed(Slot::New),
        ]),
        rule(),
        P::Input(Slot::Again),
        card(
            CardKind::Warning,
            "忘記主密碼就打不開",
            "沒有後門，公司資訊單位與開發者都幫不上忙。建立之後，下一步會給你一組紙本復原碼。",
            "",
            Vec::new(),
        ),
        P::Buttons(vec![act(Act::Create, "建立", B::Primary)]),
    ]
}

fn named(app: &App, copy: &Copy) -> (String, String) {
    let what = match copy.place {
        Place::Main => "正式檔",
        Place::Pending => "還沒換上的新內容",
        Place::Previous => "換檔前保留的原檔",
        Place::Backup => "備份",
    };
    let when = copy.saved_at.map(|t| words::minute(app.now.local(t)));
    let revision = copy.revision.map(|r| format!("第 {r} 版"));
    let detail = match &copy.head {
        Err(e) => words::describe(&vault_flow::Error::Vault(*e)),
        Ok(_) => [when.clone(), revision]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("，"),
    };
    (what.into(), detail)
}

/// Before the password is right, nobody can tell who made a file.
fn costly(kdf: &KdfParams) -> Option<Part> {
    let KdfParams::Argon2 { memory_bytes, .. } = kdf else {
        return None;
    };
    let mb = memory_bytes >> 20;
    kdf.is_costly().then(|| {
        text(format!(
            "打開這份檔案要用 {mb} MB 記憶體，可能要等上數十秒。不確定檔案來源時，請不要輸入密碼。"
        ))
    })
}

fn backup_warning(app: &App) -> Option<Part> {
    let error = app.state.backup_error?;
    Some(card(
        CardKind::Error,
        "部分備份讀不到",
        &words::describe(&error),
        "可以選擇下方列出的檔案，或確認備份位置和讀取權限後再試。",
        Vec::new(),
    ))
}

fn gate(app: &App, copies: &[Copy], choose: bool, pick: Option<usize>, by_code: bool) -> Vec<Part> {
    let mut parts = vec![title("FastVault")];
    if choose && pick.is_none() {
        parts.extend(backup_warning(app));
        parts.push(text(
            "請選擇要打開哪一份。沒選的不會刪除，會移進備份資料夾，之後還能再打開。",
        ));
        for (n, copy) in copies.iter().enumerate() {
            let (what, detail) = named(app, copy);
            let row = act(Act::Pick(n), &what, B::Normal).disabled(copy.head.is_err());
            parts.push(P::Choice(row, detail, None));
        }
        if copies.is_empty() {
            parts.push(dim("找不到任何可以打開的檔案。"));
        }
        let more = act(Act::Copies, "列出所有備份", B::Normal);
        parts.push(P::Buttons(vec![
            more,
            act(Act::Look, "重新讀取", B::Normal),
        ]));
        return parts;
    }
    if let Some(copy) = pick.and_then(|n| copies.get(n)) {
        let (what, detail) = named(app, copy);
        parts.push(dim(format!("{what}　{detail}")));
    }
    if pick.is_none()
        && let Some(first) = copies.first().filter(|c| c.head.is_err())
    {
        if copies.iter().all(|c| c.head.is_err()) {
            let copy = copies
                .iter()
                .find(|c| c.place == Place::Main)
                .unwrap_or(first);
            let main = copy.place == Place::Main;
            let (_, detail) = named(app, copy);
            parts.push(card(
                CardKind::Error,
                if main {
                    "正式檔打不開"
                } else {
                    "待換上的檔案打不開"
                },
                &detail,
                if main {
                    "原檔會改名保留，不會刪除。"
                } else {
                    "請先確認備份內容。"
                },
                vec![act(Act::Copies, "改用備份", B::Primary)],
            ));
            return parts;
        }
        parts.push(dim(
            "較新的副本讀不到。可以先解鎖其他副本，確認後才會使用。",
        ));
    }
    if !app.state.settled {
        parts.push(dim("上次的內容已寫入，正在等待換上正式檔。"));
    }
    let candidates = match pick {
        Some(n) => copies.get(n..=n).unwrap_or_default(),
        None => copies,
    };
    parts.extend(
        candidates
            .iter()
            .filter_map(|c| c.head.as_ref().ok())
            .find_map(|h| costly(&h.kdf)),
    );
    parts.push(P::Input(Slot::Password));
    parts.push(P::Buttons(vec![
        act(Act::Unlock, "解鎖", B::Primary).disabled(app.busy.is_some()),
        show(app, Slot::Password),
    ]));
    parts.push(P::Gap(16.0));
    let mut other = Vec::new();
    if by_code {
        parts.push(dim(
            "可以用小寫，也可以不打連字號。解鎖後要先設定新的主密碼。",
        ));
        other.push(act(Act::WithPassword, "改用主密碼", B::Normal));
        other.push(act(Act::PickRecoveryFile, "自己選復原檔", B::Normal));
    } else {
        other.push(act(Act::WithCode, "忘記主密碼", B::Normal));
    }
    if choose {
        other.push(act(Act::Back, "選別的檔案", B::Normal));
    } else {
        other.push(act(Act::Copies, "改用舊的備份", B::Normal));
    }
    parts.push(P::Buttons(other));
    parts
}

/// Only an automatic search tries copies in order of freshness.
fn confirm(app: &App, c: &Candidate, copies: &[Copy], picked: bool) -> Vec<Part> {
    let mut parts = vec![title("要用這一份嗎？")];
    if let Some(copy) = copies.get(c.at) {
        let (what, detail) = named(app, copy);
        parts.push(text(format!("{what}　{detail}")));
    }
    parts.push(dim(format!(
        "裡面有 {} 個項目。",
        c.opened
            .vault
            .entries()
            .iter()
            .filter(|e| !e.in_bin)
            .count()
    )));
    if let Some(error) = c.opened.skipped_error {
        parts.push(card(
            CardKind::Warning,
            "有較新的副本讀不到",
            &words::describe(&error),
            "建議先返回，確認較新的檔案。改用這一份會看不到之後的修改。",
            Vec::new(),
        ));
    } else if picked && c.opened.place != Place::Backup {
        parts.push(dim(
            "請確認選取的檔案。使用這一份時，其他未選取的內容會移進備份資料夾。",
        ));
    } else if c.at > 0 && c.opened.place != Place::Backup {
        parts.push(card(
            CardKind::Warning,
            "有較新的副本尚未開啟",
            "較新的副本可能使用不同的主密碼，或檔案已損壞。",
            "可以返回再試。用舊的這份時，較新的內容會移進備份。",
            Vec::new(),
        ));
    }
    if c.opened.notices.another_vault {
        parts.push(card(
            CardKind::Warning,
            "這不是這台電腦上次開啟的保險箱",
            "檔案換成了另一個保險箱，雖然主密碼打得開。",
            "如果不是你自己換的，請先返回，確認檔案從哪裡來。",
            Vec::new(),
        ));
    }
    if let Some(newest) = c.opened.notices.older_than {
        parts.push(card(
            CardKind::Warning,
            "這份比這台電腦上次看到的舊",
            &format!(
                "這份是第 {} 版，上次看到第 {newest} 版。",
                c.opened.vault.revision()
            ),
            "如果不是你自己還原的，請先確認檔案有沒有被換掉。",
            Vec::new(),
        ));
    }
    if c.opened.place == Place::Backup {
        parts.push(dim(
            "這份備份之後的修改不會出現。目前的正式檔會移進備份資料夾，不會刪除。",
        ));
    }
    parts.push(P::Buttons(vec![
        act(Act::Enter, "用這一份", B::Primary),
        act(Act::Back, "返回", B::Normal),
    ]));
    parts
}

fn shown(app: &App, field: Field, secret: bool) -> Option<Shown> {
    let value = app.value(field).filter(|v| !v.is_empty())?;
    Some(match (secret, app.reveals_field(field)) {
        (true, true) => Shown::Open(value),
        (true, false) => Shown::Dots,
        _ => Shown::Text(value.to_string()),
    })
}

/// The fields of the selected entry, or of an earlier version of it.
fn fields(app: &App) -> Vec<Part> {
    let mut parts = Vec::new();
    let copy = |field| act(Act::CopyField(field), "複製", B::Normal);
    let peek = |field| reveal(Act::ShowField(field), app.reveals_field(field));
    let mut add = |label: &str, field, secret, buttons| {
        if let Some(value) = shown(app, field, secret) {
            parts.push(P::Value(label.into(), value, buttons));
        }
    };
    add("帳號", Field::User, false, vec![copy(Field::User)]);
    add(
        "密碼",
        Field::Secret,
        true,
        vec![peek(Field::Secret), copy(Field::Secret)],
    );
    let mut web = vec![copy(Field::Url)];
    let url = app.value(Field::Url).unwrap_or_default();
    if words::web(&url).is_some() {
        web.insert(0, act(Act::OpenUrl, "開啟", B::Normal));
    }
    add("網址", Field::Url, false, web);
    for (n, (name, protected)) in app.custom_fields().iter().enumerate() {
        let field = Field::Custom(n);
        let mut buttons = vec![copy(field)];
        if *protected {
            buttons.insert(0, peek(field));
        }
        add(name, field, *protected, buttons);
    }
    add("備註", Field::Notes, false, Vec::new());
    parts
}

fn entry(app: &App) -> Vec<Part> {
    let (Some(vault), Some(id)) = (app.vault(), app.selected()) else {
        let mut parts = vec![title("沒有選取項目")];
        parts.push(dim(
            "按 Ctrl+N 新增項目，或從 KeePassXC、瀏覽器匯入現有的密碼。",
        ));
        parts.push(P::Buttons(vec![
            act(Act::NewEntry, "新增項目", B::Primary),
            act(Act::ImportFile, "匯入", B::Normal),
        ]));
        return parts;
    };
    let Some(e) = vault.entries().into_iter().find(|e| e.id == id) else {
        return Vec::new();
    };
    let mut parts = vec![title(e.title.as_str())];
    let groups = vault.groups();
    let group = groups
        .iter()
        .find(|g| g.id == e.group && g.parent.is_some());
    let mut about: Vec<String> = group.map(|g| g.name.clone()).into_iter().collect();
    if let Some(t) = e.modified {
        about.push(format!("{} 修改", words::minute(app.now.local(t))));
    }
    parts.push(dim(about.join("，")));
    if e.in_bin {
        parts.push(P::Buttons(vec![
            act(Act::FromBin, "移回清單", B::Primary),
            act(Act::DeleteForever, "永久刪除", B::Danger).icon(Icon::Trash),
        ]));
        parts.push(dim(
            "永久刪除會連同修改歷程與附件一起移除。較早的備份裡仍然有，直到備份過期。",
        ));
    } else {
        parts.push(P::Buttons(vec![
            act(Act::Edit, "編輯", B::Primary),
            act(Act::History, &history_button(vault, &id), B::Normal),
            act(Act::Attach, "加入附件", B::Normal),
            act(Act::ToBin, "移到回收筒", B::Normal).icon(Icon::Trash),
        ]));
    }
    parts.push(P::Gap(12.0));
    parts.extend(fields(app));
    for (n, name) in vault.attachment_names(&id).into_iter().enumerate() {
        let mut buttons = vec![act(Act::SaveAttachment(n), "另存", B::Normal)];
        if !e.in_bin {
            buttons.push(act(Act::RemoveAttachment(n), "移除", B::Normal));
        }
        parts.push(P::Value("附件".into(), Shown::Text(name), buttons));
    }
    parts
}

fn history_button(vault: &Vault, id: &Id) -> String {
    match vault.version_times(id).len() {
        0 => "修改歷程".into(),
        n => format!("修改歷程（{n}）"),
    }
}

/// What was changed after a version, by the labels of the fields.
fn changed_after(vault: &Vault, id: &Id, n: usize) -> String {
    let Some(changes) = vault.version_changes(id, n) else {
        return String::new();
    };
    let mut names: Vec<&str> = changes.fields.iter().map(|f| label(f)).collect();
    if changes.attachments {
        names.push("附件");
    }
    match names.is_empty() {
        true => "沒有欄位改變".into(),
        false => format!("改了{}", names.join("、")),
    }
}

fn edit(app: &App, editor: &Editor) -> Vec<Part> {
    let groups = app.vault().map(Vault::groups).unwrap_or_default();
    let group = groups.iter().find(|g| g.id == editor.group);
    let group = match group {
        Some(g) if g.parent.is_some() => g.name.as_str(),
        _ => "（最上層）",
    };
    let mut parts = vec![
        title(if editor.is_new {
            "新增項目"
        } else {
            "編輯項目"
        }),
        // First, so that they are in sight however long the page gets.
        P::Buttons(vec![
            act(Act::Save, "儲存", B::Primary).disabled(app.busy.is_some()),
            act(Act::Cancel, "取消", B::Normal),
        ]),
        P::Input(Slot::Title),
        P::Input(Slot::User),
        P::Input(Slot::Secret),
        P::Buttons(vec![
            show(app, Slot::Secret),
            copy_typed(Slot::Secret),
            act(Act::Generate(true), "產生（含符號）", B::Normal),
            act(Act::Generate(false), "產生（只有英數）", B::Normal),
        ]),
        P::Input(Slot::Url),
        P::Value(
            "群組".into(),
            Shown::Text(group.into()),
            vec![act(Act::EditGroup, "變更", B::Normal)],
        ),
        P::Input(Slot::Notes),
    ];
    // Saving keeps nothing of what it changes.
    if app.vault().is_some_and(|v| v.history_limit() == Some(0)) {
        parts.insert(
            2,
            dim("這個保險箱設定為不保留修改歷程，儲存後改掉的內容與先前的版本都不會保留。"),
        );
    }
    for (n, (_, protected)) in editor.custom.iter().enumerate() {
        parts.push(P::Input(Slot::Custom(n)));
        let switch = match protected {
            true => "改為明文",
            false => "改為密文",
        };
        let mut buttons = vec![
            act(Act::SwitchCustom(n), switch, B::Normal),
            act(Act::RemoveCustom(n), "移除這個欄位", B::Normal),
        ];
        if *protected {
            let slot = Slot::Custom(n);
            buttons.splice(0..0, [show(app, slot), copy_typed(slot)]);
        }
        parts.push(P::Buttons(buttons));
    }
    parts.push(P::Input(Slot::CustomName));
    parts.push(P::Buttons(vec![
        act(Act::AddCustom, "加入明文欄位", B::Normal),
        act(Act::AddSecret, "加入密文欄位", B::Normal),
    ]));
    parts.push(dim("兩種都會加密存檔；密文欄位另外會在畫面上遮住。"));
    parts
}

fn history(app: &App, entry: &Id, version: Option<usize>) -> Vec<Part> {
    let Some(vault) = app.vault() else {
        return Vec::new();
    };
    let times = vault.version_times(entry);
    let when = |n: usize| {
        let time = times.get(n).copied().flatten();
        time.map_or("時間不明".into(), |t| words::minute(app.now.local(t)))
    };
    let Some(n) = version else {
        let present = vault.entries().into_iter().find(|e| e.id == *entry);
        let time = present.and_then(|e| e.modified);
        let time = time.map_or("時間不明".into(), |t| words::minute(app.now.local(t)));
        let mut parts = vec![title("修改歷程")];
        match vault.history_limit() {
            Some(0) => parts.push(dim("這個保險箱設定為不保留修改歷程。")),
            Some(n) => parts.push(dim(format!("每個項目最多保留 {n} 版，更早的會自動移除。"))),
            None => {}
        }
        parts.push(text(format!("現在的內容　{time}")));
        if times.is_empty() {
            parts.push(dim("這個項目還沒有修改歷程。"));
        }
        for n in (0..times.len()).rev() {
            let row = act(Act::Version(n), &when(n), B::Normal);
            parts.push(P::Choice(row, changed_after(vault, entry, n), None));
        }
        parts.push(P::Buttons(vec![act(Act::Back, "返回", B::Normal)]));
        return parts;
    };
    let name = vault.version_field(entry, n, "Title").unwrap_or_default();
    let mut parts = vec![title(name.as_str()), dim(format!("{} 的版本", when(n)))];
    parts.extend(fields(app));
    parts.push(dim(match vault.history_limit() {
        Some(0) => "這個保險箱設定為不保留修改歷程：還原後，現在的內容和其他版本都會移除，只能從較早的備份找回。",
        _ => "還原後，現在的內容會記在修改歷程裡，可以再換回來。",
    }));
    parts.push(P::Buttons(vec![
        act(Act::RestoreVersion, "還原成這一版", B::Primary),
        act(Act::Back, "返回", B::Normal),
    ]));
    parts
}

fn drafts(app: &App) -> Vec<Part> {
    let mut parts = vec![
        title("上次沒完成的編輯"),
        text("鎖定時還沒儲存的內容都在這裡。決定之前，保險箱的內容不會改變。"),
    ];
    let opened: Vec<_> = app.session.iter().flat_map(Session::drafts).collect();
    let Some(vault) = app.vault() else {
        return parts;
    };
    let entries = vault.entries();
    for (n, (_, draft)) in opened.iter().enumerate() {
        let there = entries.iter().find(|e| e.id == draft.entry);
        let named = draft.fields.iter().find(|f| f.name == "Title");
        let name = named.map_or("", |f| &f.value);
        let name = if name.is_empty() {
            "（沒有名稱）"
        } else {
            name
        };
        let differs: Vec<&str> = draft
            .fields
            .iter()
            .filter(|f| {
                // Hidden or not is a change as well, of the user's own fields.
                let own =
                    !["Title", "UserName", "Password", "URL", "Notes"].contains(&f.name.as_str());
                let flag = (f.name.clone(), f.protected);
                vault.field(&draft.entry, &f.name).unwrap_or_default() != f.value
                    || own && !vault.field_names(&draft.entry).contains(&flag)
            })
            .map(|f| label(&f.name))
            .collect();
        let now = vault.field_names(&draft.entry);
        let kept = |name: &str| draft.fields.iter().any(|f| f.name == name);
        let gone: Vec<&str> = now
            .iter()
            .filter(|(name, _)| {
                !kept(name)
                    && (!["Title", "UserName", "Password", "URL", "Notes"].contains(&name.as_str())
                        || vault
                            .field(&draft.entry, name)
                            .is_some_and(|v| !v.is_empty()))
            })
            .map(|(name, _)| label(name))
            .collect();
        let mut about = Vec::new();
        if !differs.is_empty() {
            about.push(format!("和現在不同的欄位：{}", differs.join("、")));
        }
        if !gone.is_empty() {
            about.push(format!("會移除的欄位：{}", gone.join("、")));
        }
        let detail = match there {
            None => "還沒有這個項目，套用後會新增。".into(),
            Some(entry) => {
                if entry.in_bin {
                    about.push("目前在回收桶內".into());
                }
                if entry.group != draft.group {
                    about.push("群組和現在不同".into());
                }
                if about.is_empty() {
                    "欄位和現在相同。".into()
                } else {
                    about.join("。")
                }
            }
        };
        parts.push(card(
            CardKind::Info,
            name,
            &detail,
            "",
            vec![
                act(Act::DraftApply(n), "繼續編輯", B::Primary),
                act(Act::DraftCopy(n), "另存一筆", B::Normal),
                act(Act::DraftDrop(n), "捨棄", B::Danger).icon(Icon::Trash),
            ],
        ));
    }
    for (n, _) in app.others.iter().enumerate() {
        parts.push(card(
            CardKind::Warning,
            "有一筆草稿要用另一個主密碼打開",
            "它是在換主密碼之前寫的，或檔案已損壞。",
            "可以留著，日後用舊的備份與舊的主密碼打開。",
            vec![act(Act::DraftDrop(opened.len() + n), "捨棄", B::Danger).icon(Icon::Trash)],
        ));
    }
    if opened.is_empty() && app.others.is_empty() {
        parts.push(dim("沒有待處理的草稿。"));
    }
    parts.push(P::Buttons(vec![act(Act::Later, "以後再決定", B::Normal)]));
    parts
}

fn label(name: &str) -> &str {
    match name {
        "Title" => "名稱",
        "UserName" => "帳號",
        "Password" => "密碼",
        "URL" => "網址",
        "Notes" => "備註",
        other => other,
    }
}

fn password(app: &App, forced: bool) -> Vec<Part> {
    let mut parts = vec![title("設定新的主密碼")];
    if forced {
        parts.push(text(
            "你用復原碼打開了保險箱。請先設定新的主密碼，完成後才能繼續。",
        ));
    } else {
        parts.push(text(
            "換了之後，舊的復原碼會失效，下一步會建立新的一組。舊的備份仍然要用舊的主密碼打開。",
        ));
        parts.push(P::Input(Slot::Password));
    }
    parts.push(P::Input(Slot::New));
    parts.push(P::Buttons(vec![
        act(Act::SuggestPassword, "產生一組", B::Normal),
        show(app, Slot::New),
        copy_typed(Slot::New),
    ]));
    parts.push(rule());
    parts.push(P::Input(Slot::Again));
    parts.push(P::Buttons(vec![
        act(Act::NewPassword, "更換", B::Primary),
        act(
            Act::Cancel,
            if forced { "取消並鎖定" } else { "取消" },
            B::Normal,
        ),
    ]));
    if !forced {
        parts.push(P::Gap(16.0));
        parts.push(card(
            CardKind::Warning,
            "懷疑主密碼外洩時",
            "只換主密碼不夠：舊的備份與復原檔仍然能用舊的主密碼打開。換好之後可以在上面輸入目前的主密碼，再按下面的按鈕把它們刪除。已經被複製走的檔案收不回來，重要的密碼要到各系統更換。",
            "",
            vec![act(Act::ForgetOld, "刪除舊主密碼時期的備份與復原檔", B::Danger).icon(Icon::Trash)],
        ));
    }
    parts
}

fn backups(app: &App, copies: Option<&[Copy]>) -> Vec<Part> {
    let mut parts = vec![title("從備份還原")];
    let Some(copies) = copies else {
        return parts;
    };
    parts.extend(backup_warning(app));
    parts.push(text(
        "選一份備份，先看它和現在有什麼不同，再決定要不要還原。",
    ));
    if copies.is_empty() {
        parts.push(dim("還沒有任何備份。"));
    }
    for (n, copy) in copies.iter().enumerate() {
        let (_, detail) = named(app, copy);
        let row = act(Act::Backup(n), &detail, B::Normal).disabled(copy.head.is_err());
        parts.push(P::Choice(row, String::new(), None));
    }
    parts.push(P::Buttons(vec![act(Act::Later, "返回", B::Normal)]));
    parts
}

fn other(
    app: &App,
    from: &Other,
    vault: Option<&Vault>,
    changes: &[vault_core::vault::Change],
    needs_password: bool,
) -> Vec<Part> {
    let backup = matches!(from, Other::Backup(..));
    let mut parts = vec![title(if backup {
        "從備份還原"
    } else {
        "匯入保險箱檔案"
    })];
    match from {
        Other::Backup(copies, n) => {
            if let Some(copy) = copies.get(*n) {
                parts.push(dim(named(app, copy).1));
            }
        }
        Other::File(path, _) => {
            let name = path.file_name().unwrap_or_default();
            parts.push(dim(name.to_string_lossy()));
        }
    }
    if needs_password {
        let kdf = match from {
            Other::Backup(copies, n) => copies
                .get(*n)
                .and_then(|c| c.head.as_ref().ok())
                .map(|h| &h.kdf),
            Other::File(_, file) => Some(file.kdf()),
        };
        parts.extend(kdf.and_then(costly));
        parts.push(text("請輸入這份檔案當時的主密碼。"));
        parts.push(P::Input(Slot::Password));
        parts.push(P::Buttons(vec![
            act(Act::OpenOther, "開啟", B::Primary).disabled(app.busy.is_some()),
            act(Act::Back, "返回", B::Normal),
        ]));
        return parts;
    }
    let Some(vault) = vault else {
        return parts;
    };
    let count = vault.entries().iter().filter(|e| !e.in_bin).count();
    parts.push(text(format!("裡面有 {count} 個項目。")));
    if !backup {
        parts.push(dim(
            "全部會放進一個新的群組，連同附件與修改歷程。現有的項目不會被改動。",
        ));
        parts.push(P::Buttons(vec![
            act(Act::ImportNow, "匯入", B::Primary),
            act(Act::Back, "取消", B::Normal),
        ]));
        return parts;
    }
    if changes.is_empty() {
        parts.push(dim("內容和現在完全相同。"));
    }
    for (kind, head) in [
        (ChangeKind::Gone, "還原後會消失"),
        (ChangeKind::Different, "會變回舊的內容"),
        (ChangeKind::Added, "會重新出現"),
    ] {
        let names: Vec<&str> = changes
            .iter()
            .filter(|c| c.kind == kind)
            .map(|c| {
                if c.title.is_empty() {
                    "（沒有名稱）"
                } else {
                    c.title.as_str()
                }
            })
            .collect();
        if !names.is_empty() {
            let more = match names.len().saturating_sub(PREVIEW) {
                0 => String::new(),
                more => format!("，還有 {more} 個"),
            };
            let first = names.get(..PREVIEW).unwrap_or(&names).join("、");
            let all = Shown::Text(first + &more);
            parts.push(P::Value(
                format!("{head}（{} 個）", names.len()),
                all,
                Vec::new(),
            ));
        }
    }
    parts.push(dim(
        "主密碼與復原碼維持現在的。還原前會先確認目前的內容已有備份，無法備份時會停止還原。",
    ));
    parts.push(P::Buttons(vec![
        act(Act::Restore, "還原", B::Primary).disabled(changes.is_empty()),
        act(Act::Back, "返回", B::Normal),
    ]));
    parts
}

fn import(page: &ImportPage) -> Vec<Part> {
    let mut parts = vec![title("匯入"), dim(page.name.as_str())];
    let encodings = [
        (None, "自動判斷"),
        (Some(Encoding::Utf8), "UTF-8"),
        (Some(Encoding::Big5), "Big5（繁體）"),
        (Some(Encoding::Gb18030), "GB18030（簡體）"),
    ];
    let choice = |(encoding, label): (Option<Encoding>, &str)| {
        let kind = if page.encoding == encoding {
            B::Primary
        } else {
            B::Normal
        };
        act(Act::ImportEncoding(encoding), label, kind)
    };
    parts.push(dim("文字編碼"));
    parts.push(P::Buttons(encodings.into_iter().map(choice).collect()));
    if page.parsed.as_ref().is_ok_and(|import| import.guessed) {
        parts.push(text("編碼是猜的。請看下面的內容是否正確，不對就選另一種。"));
    }
    let import = match &page.parsed {
        Ok(import) => import,
        Err(e) => {
            parts.push(card(
                CardKind::Error,
                "這個檔案讀不出來",
                &words::import(e),
                "",
                Vec::new(),
            ));
            parts.push(P::Buttons(vec![act(Act::Cancel, "取消", B::Normal)]));
            return parts;
        }
    };
    let mut mapping = import.mapping.clone();
    let from = mapping.fields().into_iter().zip(FIELDS).enumerate();
    let from = from.map(|(n, (column, field))| {
        let column = column.map_or("（沒有）".into(), |at| ImportPage::column(import, at));
        act(
            Act::ImportColumn(n),
            &format!("{field}：{column}"),
            B::Normal,
        )
    });
    parts.push(dim("每一項取自檔案的哪一欄，按下可以更改"));
    parts.push(P::Buttons(from.collect()));
    let row = act(Act::ImportHeader, "第一列是欄位名稱", B::Normal);
    let detail = "打開後，第一列的文字會顯示在畫面上，而且不會匯入。";
    parts.push(P::Choice(row, detail.into(), Some(page.has_header())));
    let no_password = import.mapping.password.is_none();
    if no_password {
        parts.push(text("認不出哪一欄是密碼，請先選擇。"));
    }
    let count = |f: &dyn Fn(&vault_core::import::Flags) -> bool| {
        import.rows.iter().filter(|r| f(&r.flags)).count()
    };
    let same = count(&|f| f.repeated || f.duplicate_existing);
    let wanted = page.wanted(import).count();
    parts.push(text(format!(
        "讀到 {} 筆，會匯入 {wanted} 筆。",
        import.rows.len()
    )));
    let mut note = |n: usize, words: &str| {
        if n > 0 {
            parts.push(dim(format!("{n} 筆{words}")));
        }
    };
    note(count(&|f| f.missing_password), "沒有密碼");
    note(count(&|f| f.missing_title), "沒有名稱");
    note(
        count(&|f| f.unusual_password),
        "的密碼含有特別的字，編碼選錯時會這樣，匯入後請抽查",
    );
    note(
        count(&|f| f.placeholder),
        "的密碼含有 {TITLE} 這類寫法，會照原字匯入",
    );
    note(count(&|f| f.unstorable), "含有存不進去的控制字元，不會匯入");
    if same > 0 {
        let row = act(Act::ImportDuplicates, "重複的也匯入", B::Normal);
        let detail = format!(
            "{same} 筆和檔案裡另一筆完全相同，或名稱、帳號與網址和保險箱裡的項目相同。密碼可能不同，請先確認。"
        );
        parts.push(P::Choice(row, detail, Some(page.with_duplicates)));
    }
    for column in &import.unmapped {
        let header = ImportPage::column(import, column.column);
        parts.push(dim(format!(
            "「{header}」沒有對應，{} 筆的內容不會匯入",
            column.rows
        )));
    }
    parts.push(P::Gap(8.0));
    for row in page.wanted(import).take(PREVIEW) {
        let (title, user) = (row.title.as_str(), row.username.as_str());
        parts.push(text(format!("{title}　{user}")));
    }
    if wanted > PREVIEW {
        parts.push(dim(format!("還有 {} 筆", wanted - PREVIEW)));
    }
    parts.push(P::Buttons(vec![
        act(Act::ImportNow, "匯入", B::Primary).disabled(wanted == 0 || no_password),
        act(Act::Cancel, "取消", B::Normal),
    ]));
    parts.push(dim("匯入後請確認內容，再刪除原本的檔案。刪除後仍可能從硬碟、資源回收筒或備份找回，重要的密碼應該更換。"));
    parts
}

/// In the order of `Mapping::fields`.
const FIELDS: [&str; 7] = ["名稱", "帳號", "密碼", "網址", "備註", "群組", "一次性密碼"];

/// Rows of an import, or names in a backup, shown before it is carried out.
const PREVIEW: usize = 20;

fn settings(app: &App) -> Vec<Part> {
    let s = &app.settings;
    let steps = |f: fn(bool) -> Act| {
        vec![
            act(f(false), "減少", B::Normal),
            act(f(true), "增加", B::Normal),
        ]
    };
    let value =
        |label: &str, text: String, buttons| P::Value(label.into(), Shown::Text(text), buttons);
    let mut parts = vec![
        title("設定"),
        value(
            "電腦沒有人使用時鎖定",
            format!("{} 分鐘", s.idle),
            steps(Act::Idle),
        ),
        value(
            "沒有使用這個視窗時鎖定",
            format!("{} 分鐘", s.unused),
            steps(Act::Unused),
        ),
        value(
            "密碼留在剪貼簿的時間",
            format!("{} 秒", s.clip),
            steps(Act::Clip),
        ),
        dim("鎖定 Windows、睡眠、關閉螢幕與遠端連線中斷時，一律立即鎖定。"),
        P::Gap(16.0),
    ];
    let mut buttons = vec![act(Act::PickSecond, "選擇資料夾", B::Normal)];
    let place = match &s.second {
        Some(path) => {
            buttons.push(act(Act::NoSecond, "停用", B::Normal));
            path.display().to_string()
        }
        None => "沒有設定".into(),
    };
    parts.push(value("第二個備份位置", place, buttons));
    if let Some(error @ vault_store::Error::Disk(vault_store::disk::DiskError::Redirected)) =
        app.second_error
    {
        parts.push(text(words::describe(&Error::Files(error))));
    }
    let last = app.state.second_ok.map(|t| words::minute(app.now.local(t)));
    let last = match (&s.second, last) {
        (None, _) => {
            "備份和保險箱都在同一顆硬碟，硬碟壞了會一起失去。建議選隨身碟或檔案伺服器的資料夾。"
                .into()
        }
        (Some(_), Some(t)) => format!("上次備份到那裡：{t}"),
        (Some(_), None) => "還沒有成功備份到那裡。".into(),
    };
    parts.push(dim(last));
    parts.push(dim(format!("保險箱在 {}", app.layout.root.display())));
    parts.push(P::Gap(16.0));
    parts.push(P::Buttons(vec![act(Act::Later, "完成", B::Primary)]));
    parts
}

/// What needs the user's attention, most urgent first.
pub fn alerts(app: &App) -> Vec<(Alert, String)> {
    let Some(session) = &app.session else {
        return Vec::new();
    };
    let mut all = Vec::new();
    let mut add = |when: bool, alert: Alert, words: &str| {
        if when {
            all.push((alert, words.to_owned()));
        }
    };
    let drafts = session.drafts().count() + app.others.len();
    let settled = app.state.settled;
    add(
        session.vault().is_read_only(),
        Alert::ReadOnly,
        "只能看：編號重複，按此修復",
    );
    add(
        app.state.record_missing,
        Alert::Record,
        "本機紀錄寫不進去，正在重試",
    );
    add(
        !settled && !app.state.record_missing && app.busy.is_none(),
        Alert::Waiting,
        match app.state.refused {
            true => "已寫入，但 Windows 不讓它換上正式檔",
            false => "已寫入，等待換上正式檔",
        },
    );
    add(app.state.backup_missing, Alert::Backup, "備份沒有更新");
    add(
        drafts > 0,
        Alert::Drafts,
        &format!("{drafts} 筆沒完成的編輯"),
    );
    add(
        app.code_ok == Some(false) && settled,
        Alert::NoCode,
        "沒有有效的復原碼",
    );
    let second = app.settings.second.is_some();
    if second && let Some(error) = app.second_error {
        let warning = match error {
            vault_store::Error::SecondDiffers(n) => {
                format!("第二個備份位置有 {n} 個同名檔案內容不同，已保留兩邊的檔案")
            }
            vault_store::Error::Disk(vault_store::disk::DiskError::Redirected) => {
                "第二個備份位置不支援連結或掛載資料夾，請選擇實際資料夾".into()
            }
            _ => "第二個備份位置未完整同步，請確認連線和檔案".into(),
        };
        add(true, Alert::SecondOld, &warning);
    }
    add(!second, Alert::NoSecond, "備份都在同一顆硬碟");
    add(
        app.notices.weak_kdf,
        Alert::WeakKdf,
        "加密強度偏低，換主密碼可以提高",
    );
    add(
        app.now.exposed,
        Alert::Exposed,
        "Windows 的記憶體、畫面保護或鎖定通知不完整",
    );
    all
}

pub fn alert_row(alert: Alert, words: &str) -> crate::form::Do<Act> {
    act(Act::Warning(alert), words, B::Normal).icon(icon_for(alert))
}

/// The lines printed around the code.
pub fn on_paper(file: &str, now: Now) -> Vec<String> {
    vec![
        "FastVault 紙本復原碼".into(),
        format!("建立日期：{}", words::day(now.local(now.secs))),
        format!("復原檔：{file}"),
        "忘記主密碼時，用這組復原碼搭配備份資料夾裡的復原檔才打得開保險箱。".into(),
        "在 KeePassXC 使用時，請連同連字號照原樣輸入大寫。請收在安全的地方。".into(),
    ]
}
