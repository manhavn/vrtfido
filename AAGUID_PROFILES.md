# AAGUID identity profiles (0.4.3)

The default profile on both desktop and Android is `vrtfido`. Existing credential IDs and keys are not modified.

Desktop: `--aaguid-profile vrtfido` or `--aaguid-profile custom:<uuid>`. When `--aaguid-profile` is omitted, the daemon automatically restores the active profile saved in the database (`aaguid.active`), defaulting to `vrtfido`. Passing `--aaguid-profile` on the command line overrides the stored database selection for that run.

Web CMS: open the **AAGUID Profiles** tab to add named custom 16-byte UUID profiles (with an optional UUIDv4 generator), switch the active identity immediately without restarting the daemon, or delete saved custom profiles. Profiles (`aaguid.profiles`) and the active selection (`aaguid.active`) are stored in the database `app_settings` table (all backends and JSON export/import). Deleting the currently active profile resets the active identity to `vrtfido` while leaving existing credentials unchanged.

Android: stop the server, long-press the **Credential Provider Settings** button, and choose **Authenticator identity**. A new selection is applied on the next server start and saved to the database (`aaguid.active`). Subsequent service restarts restore the database selection, including any changes made through Web CMS; the Android picker no longer overrides those changes with an old default. Selecting another identity in the Android picker explicitly takes precedence once on the next start. When upgrading from older Android builds, the previous Android selection is used as a fallback only if the database has no saved active profile.

The profile on Android is set once at service startup. Credentials created before a profile change remain stored unchanged.

## Custom AAGUID profiles (0.4.3)

Android: stop the server, long-press Credential Provider Settings, select **Add custom**, enter a name and any canonical 16-byte UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). The AAGUID input starts empty and shows only a format placeholder. Select the saved profile in the identity picker and restart the server. **Manage** lets you delete a custom profile. Profiles persist in Android SharedPreferences; deletion does not delete credentials. The selected identity resets to VrtFido if deleted.

Desktop & Web CMS: use the **AAGUID Profiles** tab in the Web CMS or pass `--aaguid-profile custom:123e4567-e89b-42d3-a456-426614174000` (any valid canonical 16-byte UUID). The custom UUID is used for newly registered credentials and CTAP GetInfo; previously stored credentials are not rewritten.

Custom profiles are self-declared; they do not provide manufacturer attestation, third-party provider identity or synchronization.
