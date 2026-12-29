# Nexus Social integration

This is the existing Nexus Social application, with its feed, posts, likes, comments and profile preserved. The Python server serves both the JSON backend and static frontend on port 8080; there is no second frontend process or build step.

Use the project-root RUN_COMMANDS.txt from C:\PROJECTS\VerityID. The shared backend virtual environment supplies Argon2id and PyJWT. Run `python -m scripts.connect_nexus` from the backend directory once to register this local application. Generated API credentials are stored privately in data/integration.json and must not be committed or printed.

API mode is mandatory during integrated startup. Register at VerityID, then use the same email and a separate local password at NexusSocial. Sign in with the Nexus credentials first. The bridge checks account ownership and a fresh application-specific proof before protected access. Users who previously signed in only through VerityID may need the administrator reset below to establish a local password.

Existing scrypt passwords are preserved and upgraded to Argon2id after a successful login. No administrator or default account is created. The two applications keep separate SQLite databases. Existing demo mode remains explicitly selectable for isolated social-function regression tests; production startup commands always select API mode.

## Administrator password reset

In a private PowerShell window at the project root, run `.\backend\.venv\Scripts\python.exe -I .\NexusSocial\reset_password.py`. Enter your VerityID administrator identifier, password and MFA code if requested. Then enter the target NexusSocial account email and confirm the new password. All input is hidden. The script checks the new Argon2id password, revokes that account's Nexus sessions and pending requests, and records the reset in the VerityID audit log.

Start a fresh sign-in using your NexusSocial password. For an unlinked account, enter the new Nexus password when prompted and complete the usual VerityID checks. Existing profile data, posts, account status, identity links and the VerityID password are preserved.

The browser tests in `backend/tests/test_nexus_browser.py` cover registration and linking an existing account after a password reset. They use temporary databases, fictional identities and an isolated blockchain. Behavioral collection is opt-in and scoring starts after enough samples establish a baseline. URL checks use rules.

Run tests using `..\backend\.venv\Scripts\python.exe -m unittest discover -s tests -v` from this directory. Tests use disposable databases and generated integration credentials.
