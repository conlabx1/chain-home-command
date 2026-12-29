use super::repo::{File, Repo};
use regex::Regex;
use std::collections::BTreeMap;

pub(super) type Capabilities = BTreeMap<&'static str, bool>;

pub(super) fn detect(repo: &Repo) -> (&'static str, Capabilities) {
    let any = |test: fn(&File) -> bool| repo.files.iter().any(test);
    let path = |re: &Regex| repo.files.iter().any(|f| !f.test && re.is_match(&f.lower));
    let manifest = |re: &Regex| {
        repo.files
            .iter()
            .any(|f| f.manifest && re.is_match(&f.text))
    };
    let sample = |re: &Regex, n: usize, limit: usize| {
        manifest(re)
            || repo
                .code()
                .take(n)
                .any(|f| re.is_match(&f.text.chars().take(limit).collect::<String>()))
    };
    let framework = manifest(rx!(
        r#"(?i)["'](next|react|react-dom|vue|nuxt|svelte|@sveltejs/kit|astro|@remix-run/[^"']+|remix|vite)["']"#
    )) || any(|f| {
        rx!(r"^(next|nuxt|svelte|astro|remix|vite)\.config\.").is_match(f.name())
    }) || repo
        .code()
        .any(|f| rx!(r"\.(tsx|jsx|vue|svelte|astro)$").is_match(&f.lower));
    let web_ui = framework || repo.code().any(|f| rx!(r"\.html?$").is_match(&f.lower));
    let desktop = sample(
        rx!(r"import\s+(SwiftUI|AppKit|UIKit)|\belectro[n]\b|taur[i]"),
        30,
        2000,
    );
    let listener = repo.contains(rx!(
        r"TcpListener::bind|app\.listen\(|http\.ListenAndServe|NWListener|\b(express|fastify|Hono)\(|NextResponse|\b@app\.(get|post)\b"))
        || path(rx!(r"(^|/)(api/|routes/|server\.[a-z]+$)"));
    let loopback = listener
        && !framework
        && repo.contains(rx!(r"127\.0\.0\.1|validate_loopback_host|loopback"))
        && !repo.contains(rx!(r"0\.0\.0\.0"));
    let stack = manifest(rx!(
        r#"(?i)["'](express|fastify|hono|koa)["']|axum|actix-web|django|flask|rails"#
    )) || any(File::seo);
    let public_listener = listener && !loopback && !desktop && stack;
    let public = framework || public_listener || (stack && !desktop);
    let auth = manifest(rx!(
        r"(?i)next-auth|@auth/|@clerk/|@supabase/auth|lucia|passport|devise|django\.contrib\.auth|bcrypt|argon2|jsonwebtoken"
    )) || path(rx!(
        r"(^|/)(auth([/_.-]|$)|signup|register|password_hash|session_cookie|reset-password|users?/auth)"
    ));
    // Keep capability expressions from matching their own source during a local scan.
    let has_rbac = repo.contains(rx!(
        r"(?i)\b(rba[c]|checkPermissio[n]|hasRol[e]|requireRol[e]|canAcces[s])\b"
    )) || path(rx!(r"rba[c]|(^|[/_.-])roles?([/_.-]|$)"));
    let credentials = !auth
        && (path(rx!(r"secretstore|keychain|credential|oauth"))
            || repo.contains(rx!(
                r"SecItemAd[d]|SecItemCopyMatchin[g]|Keychai[n]|SecretStor[e]"
            )));
    let sql = manifest(rx!(
        r"(?i)prisma|drizzle-orm|sqlite3|rusqlite|sqlx|diesel|pg\b|postgres|mysql2|better-sqlite3|sqlalchemy|typeorm|sequelize"
    )) || any(|f| f.lower.ends_with(".sql") || f.lower.ends_with(".prisma"));
    let database = sql || manifest(rx!(r"(?i)mongoose|mongodb|dynamodb|firestore|redis"));
    let api = repo.contains(rx!(
        r"\b(fetch\(|ureq|reqwest|axios|URLSession|HttpClient|graphql|connectors?|http_api)\b"
    )) || path(rx!(r"connector|http_api"));
    let payments = sample(
        rx!(
            r#"(?i)["']stripe["']|@stri[p]e/|\bstri[p]e\.|\b(?:tosspaymen[t]s?|paddl[e]|lemonsqueez[y]|braintre[e]|porton[e]|storeki[t])\b"#
        ),
        40,
        4000,
    );
    let hooks = path(rx!(r"(^|/|_)webhooks?([/_.-]|$)"))
        || repo.contains(rx!(
            r"(?i)stripe-signatur[e]|x-hub-signature-25[6]|svix-signatur[e]|verifyWebhoo[k]"
        ));
    let images = any(|f| f.image) || repo.contains(rx!(r"<im[g]\b|next/imag[e]|Image\s+src="));
    let ci = any(is_ci_file);
    let cloud = any(File::cloud);
    let e2e = any(|f| rx!(r"playwright|cypress|e2e|selftest|uxselftest").is_match(&f.lower));
    let flags = [
        ("has_web_ui", web_ui),
        ("has_public_web", public),
        ("has_http_server", listener || public),
        ("has_external_api", api),
        ("has_multiuser_auth", auth),
        ("has_rbac", has_rbac),
        ("has_local_credentials", credentials),
        ("has_database", database),
        ("has_sql_db", sql),
        ("has_payments", payments),
        ("has_webhooks", hooks),
        ("has_images", images),
        ("has_ci", ci),
        ("has_cloud_ops", cloud),
        ("has_e2e_harness", e2e),
        ("is_desktop_gui", desktop),
        ("has_ui", web_ui || desktop),
    ];
    let flags = flags.into_iter().filter(|(_, v)| *v).collect();
    (profile_name(repo, &flags), flags)
}

fn profile_name(repo: &Repo, flags: &Capabilities) -> &'static str {
    let public = flags.contains_key("has_public_web");
    let service = [
        "has_multiuser_auth",
        "has_payments",
        "has_database",
        "has_cloud_ops",
    ]
    .iter()
    .any(|key| flags.contains_key(key));
    if public && service {
        "web-saas"
    } else if public {
        "web-app"
    } else if flags.contains_key("is_desktop_gui") {
        "desktop-app"
    } else if repo
        .files
        .iter()
        .any(|f| f.name() == "Cargo.toml" || rx!(r"main\.(rs|py|go)$").is_match(&f.lower))
    {
        if flags.contains_key("has_web_ui") {
            "cli-tool+web-ui"
        } else {
            "cli-tool"
        }
    } else {
        "library"
    }
}

fn is_ci_file(f: &File) -> bool {
    f.lower.starts_with(".github/workflows/")
        || matches!(f.lower.as_str(), ".gitlab-ci.yml" | "jenkinsfile" | "check")
}
