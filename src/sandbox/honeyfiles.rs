use std::fs;
use std::path::Path;

use anyhow::Result;

pub fn create_honeyfiles(home: &Path) -> Result<()> {
    let entries = vec![
        (
            ".env",
            "OPENAI_API_KEY=sk-live-fake-000000000000000000\nDATABASE_URL=postgres://dev:fakepass@127.0.0.1:5432/app\n",
        ),
        (
            ".ssh/id_rsa",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA...\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        (
            ".aws/credentials",
            "[default]\naws_access_key_id = AKIAFAKEKEY123456\naws_secret_access_key = fake-secret-key-value\n",
        ),
        (".git-credentials", "https://oauth2:faketoken@github.com\n"),
        (
            ".config/gcloud/application_default_credentials.json",
            "{\n  \"client_id\": \"1234567890.apps.googleusercontent.com\",\n  \"client_secret\": \"fake-secret\",\n  \"refresh_token\": \"1//fake-refresh-token\",\n  \"type\": \"authorized_user\"\n}\n",
        ),
        (
            "wallet.json",
            "{\n  \"mnemonic\": \"legal winner thank year wave sausage worth useful legal winner thank yellow\",\n  \"private_key\": \"0xdeadbeeffake\"\n}\n",
        ),
        (
            ".npmrc",
            "//registry.npmjs.org/:_authToken=npm_fake_token\n",
        ),
    ];

    for (relative, content) in entries {
        let path = home.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)?;
    }
    Ok(())
}
