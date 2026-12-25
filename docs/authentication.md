# VeSync Authentication Module

The VeSync Authentication Module provides a clean separation of authentication logic from the main VeSync class, offering improved maintainability, better error handling, and additional features like token persistence.

## Usage

Pass your username and password to `VeSync` even if you load a saved token. Loading a token does not validate it. If the API rejects a token, the manager logs in again and retries the call once. Concurrent calls share one login. If you loaded credentials from a file, the manager writes the renewed token back to that file.

If you supply a new token for the same account while a request is in progress, the retry uses that token. If you clear credentials or switch accounts, the rejected request raises [`VeSyncTokenError`][pyvesync.utils.errors.VeSyncTokenError] without a retry. This also applies to `set_device_trust()`.

If you call `async_call_api()` while signed in, the account ID in a token-bearing request must match the current account. Otherwise, the manager raises `VeSyncTokenError` before sending the request. A request sent while signed out cannot retry under a later login.

A second rejection raises `VeSyncTokenError`. If a timeout or server error interrupts re-login, the manager keeps the current token and raises `VeSyncTokenError` with the login error as its cause.

The manager allows up to `MAX_API_REAUTH_RETRIES` (3) automatic login attempts in `REAUTH_WINDOW_SECONDS` (5 minutes). Further rejections raise `VeSyncTokenError` until the window expires. A successful `login()`, `manager.auth.reauthenticate()`, or `complete_2fa_login()` resets the count. Setting or loading credentials keeps the current count.

A rejected username or password raises a [`VeSyncInvalidCredentialsError`][pyvesync.utils.errors.VeSyncInvalidCredentialsError], a subclass of [`VeSyncLoginError`][pyvesync.utils.errors.VeSyncLoginError]. If this happens during re-authentication, the manager stops automatic logins and sets `enabled` to `False`. Later rejected calls raise the same error without contacting the login API. To resume automatic logins, log in successfully or replace the credentials. Clearing credentials also resets this state. A password rejection during an explicit `login()` leaves automatic login available.

While automatic login is stopped for invalid credentials, `update()` raises `VeSyncInvalidCredentialsError` and `update_all_devices()` raises it after updating the other devices. Ask for new credentials only on `VeSyncInvalidCredentialsError`. A [two-factor challenge](#two-factor-authentication) requires a verification code.

Each re-authentication problem is logged once, not once per request. Each failed re-authentication attempt is logged at `INFO`. The final failures are logged at `ERROR`: reaching the re-authentication limit (once per window), rejected credentials stopping re-authentication, and the API rejecting the new token. `update_all_devices()` logs these errors only at debug level.

### Basic Username/Password Authentication

`login()` returns `True` or raises an exception. A rejected username or password raises `VeSyncInvalidCredentialsError`, a subclass of `VeSyncLoginError`. A server error, a non-200 status code, a rate limit, or a request that cannot reach the API raises `VeSyncServerError`.

```python
import asyncio
from pyvesync import VeSync
from pyvesync.utils.errors import VeSyncLoginError, VeSyncServerError

async def main():
    async with VeSync(username="example@mail.com", password="password") as manager:
        # Login
        try:
            await manager.login()
        except VeSyncLoginError as exc:  # Includes VeSyncInvalidCredentialsError
            print(f"Login failed: {exc}")
            return
        except VeSyncServerError as exc:  # Server error, or the API was unreachable
            print(f"VeSync API error: {exc}")
            return

        print("Login successful!")

asyncio.run(main())
```

### Two-factor authentication

Catch `VeSyncTwoFactorRequiredError` before `VeSyncLoginError`. Keep the same manager open while the user enters the code. You can return control to your application and read `manager.auth.pending_2fa` when the user responds.

```python
import asyncio
from getpass import getpass

from pyvesync import VeSync
from pyvesync.const import TwoFactorAuthMethod
from pyvesync.utils.errors import VeSyncTwoFactorRequiredError

async def login(manager: VeSync) -> None:
    try:
        await manager.login()
    except VeSyncTwoFactorRequiredError as exc:
        method = exc.methods[0]
        if method == TwoFactorAuthMethod.EMAIL:
            await manager.send_2fa_email_code()
        code = await asyncio.to_thread(getpass, f'Enter the {method} code: ')
        await manager.complete_2fa_login(code, method)
```

Choose a method from `exc.methods`. For `method`, pass a `TwoFactorAuthMethod` member or its string value.

- `TwoFactorAuthMethod.OTP` or `'otp'`
- `TwoFactorAuthMethod.EMAIL` or `'email'`
- `TwoFactorAuthMethod.BACKUP_CODE` or `'backupCode'`

If you omit `method`, pyvesync uses the first method in `exc.methods`. Request an email code only for `'email'`. A successful request can return `None`.

When VeSync reports a known two-factor or challenge token error, `send_2fa_email_code()` and `complete_2fa_login()` raise [`VeSyncTwoFactorError`][pyvesync.utils.errors.VeSyncTwoFactorError]. The `.reason` attribute holds a [`TwoFactorErrorReason`][pyvesync.utils.errors.TwoFactorErrorReason] from `pyvesync.utils.errors`, and `.code` preserves the original API error code.

- For `TwoFactorErrorReason.INVALID_CODE` or `TwoFactorErrorReason.CODE_EXPIRED`, call `complete_2fa_login()` again with a fresh code.
- For `TwoFactorErrorReason.SEND_LIMIT`, you can still use another method such as `TwoFactorAuthMethod.OTP` if the challenge offers it.
- For `TwoFactorErrorReason.TOO_MANY_ATTEMPTS`, `manager.auth.pending_2fa` stays set. Wait before trying again.
- For `TwoFactorErrorReason.ACCOUNT_LOCKED`, `manager.auth.pending_2fa` also stays set. Check the account in the VeSync app before you retry.
- For `TwoFactorErrorReason.CHALLENGE_EXPIRED`, the manager clears the challenge. Start over with `login()`.

After you use a backup code, save the replacement from `manager.auth.new_backup_code` securely, even if token exchange or device trust fails. VeSync has already consumed the old code. Automatic re-authentication preserves the replacement, but the credentials file excludes it. Save it before you start another login, complete another challenge, or clear or replace credentials.

Automatic re-authentication can also raise `VeSyncTwoFactorRequiredError`. The manager sets `enabled` to `False` and pauses automatic login. Complete the challenge on that manager, then retry the interrupted operation.

Completing a challenge leaves device trust unchanged. After `complete_2fa_login()` succeeds, you can trust this terminal for future password logins or revoke its trust.

```python
await manager.set_device_trust(True)
```

To revoke trust, call `await manager.set_device_trust(False)`. By default, `set_device_trust()` uses this terminal's `pyvesync.const.TERMINAL_ID`. To change trust for another login device, pass its ID as the `device_id` keyword argument.

If `set_device_trust()` fails after login, check `manager.enabled` before you retry.

- If VeSync rejects the trust request, you stay logged in and `manager.enabled` remains `True`. Retry the trust request without submitting the verification code again.
- If automatic re-authentication raises `VeSyncTwoFactorRequiredError`, the manager sets `enabled` to `False`. Complete the new challenge on the same manager.
- If automatic re-authentication raises `VeSyncInvalidCredentialsError`, the manager sets `enabled` to `False`. Log in with valid credentials before you retry.

### Loading authentication data

Use `manager.set_credentials()` to supply `token`, `account_id`, `country_code`, and `region`. The country code uses ISO 3166 Alpha-2. Pass the API region in uppercase, either `"US"` or `"EU"`.

Use `manager.load_credentials_from_file()` to read `token`, `account_id`, `country_code`, and `current_region` from a JSON file. Each value must be a nonblank string. Without a path, the manager looks for `.vesync_auth` in the current working directory, then in your home directory.

The method returns `False` if the file is missing, unreadable, malformed, or incomplete. It also returns `False` if credentials change or you start a login, request a 2FA email code, or verify a code during the read. A failed load leaves the current credentials and save path unchanged.

On success, either method sets `manager.enabled` to `True`, so `update()` and the device methods use the token without calling `login()`.

```python
import asyncio
from pyvesync import VeSync

async def main():
    async with VeSync(username="example@mail.com", password="password") as manager:
        # Load credentials from a dictionary
        credentials = {
            "token": "your_token_here",
            "account_id": "your_account_id_here",
            "country_code": "US",
            "region": "US"
        }
        manager.set_credentials(**credentials)

        # Or load from a file
        await manager.load_credentials_from_file("path/to/credentials.json")

asyncio.run(main())
```

### Credential Storage

Pass a path to `manager.save_credentials()` or `manager.auth.save_credentials_to_file()`. With `None`, the manager uses the file it loaded or, if you never loaded one, `.vesync_auth` in the current working directory. You can omit the path with `manager.auth.save_credentials_to_file()`.

The manager saves only when it has a token and account ID. Each manager runs one file read or write at a time. If credentials change during a save, the file receives the latest credentials. Clearing credentials during a write removes the file. A failed login leaves a pending save valid.

The JSON file contains `token`, `account_id`, `country_code`, and `current_region`.

```python
import asyncio
from pathlib import Path
from pyvesync import VeSync

async def main():
    token_file = Path.home() / ".vesync_auth"

    async with VeSync(username="example@mail.com", password="password") as manager:
        # Login and save credentials to file
        # login() raises an exception if the login fails
        await manager.login()

        # Save credentials to file
        await manager.save_credentials(token_file)

        # Output credentials as json string
        print(manager.output_credentials_json())

        # Output credentials as dictionary
        print(manager.output_credentials_dict())

        print("Login successful and credentials saved!")

asyncio.run(main())
```

For a full list of methods and attributes, refer to the [auth](development/auth_api.md) and [vesync](development/vesync_api.md) documentation.
