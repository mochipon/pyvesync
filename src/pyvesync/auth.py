"""VeSync Authentication Module."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, NamedTuple

import orjson
from mashumaro.exceptions import MissingField, UnserializableDataError

from pyvesync.const import (
    ACCOUNT_AUTH_PATH,
    ACCOUNT_DATA_MANAGE_PATH,
    AUTH_METHOD_CREDENTIALS,
    DEFAULT_REGION,
    NON_EU_COUNTRY_CODES,
    TERMINAL_ID,
    DeviceTrustStatus,
    TwoFactorAuthMethod,
)
from pyvesync.models.base_models import ResponseCodeModel
from pyvesync.models.vesync_models import (
    RequestAuthBy2faModel,
    RequestGetTokenModel,
    RequestLoginTokenModel,
    RequestSendVerifyEmailCodeModel,
    RequestTrustDeviceModel,
    RespGetTokenResultModel,
    RespLoginTokenResultModel,
    ResponseLoginModel,
    ResponseSendVerifyEmailCodeModel,
)
from pyvesync.utils.errors import (
    ErrorCodes,
    ErrorTypes,
    TwoFactorChallenge,
    VeSyncAPIResponseError,
    VeSyncAPIStatusCodeError,
    VeSyncInvalidCredentialsError,
    VeSyncLoginError,
    VeSyncRateLimitError,
    VeSyncServerError,
    VeSyncTokenError,
    VeSyncTwoFactorError,
    VeSyncTwoFactorRequiredError,
)
from pyvesync.utils.helpers import Helpers
from pyvesync.utils.logs import LibraryLogger

if TYPE_CHECKING:
    from pyvesync.utils.errors import VeSyncError
    from pyvesync.vesync import VeSync

logger = logging.getLogger(__name__)


def _require_login_field(value: str | None, name: str) -> str:
    """Require a nonempty credential at the login step that needs it."""
    if not value or not value.strip():
        msg = f'Missing {name} in login response'
        raise VeSyncAPIResponseError(msg)
    return value


class _Credentials(NamedTuple):
    """One immutable snapshot shared by the event loop and file workers."""

    country_code: str
    current_region: str
    token: str | None = None
    account_id: str | None = None


class VeSyncAuth:
    """VeSync Authentication Manager.

    Handles login, token management, and persistent storage of authentication
    credentials for VeSync API access.

    Args:
        manager: VeSync manager instance for API calls
        username: VeSync account username (email)
        password: VeSync account password
        country_code: Country code in ISO 3166 Alpha-2 format

    Note:
        `login()` uses the username and password. A token can instead be set with
        `set_credentials()` or loaded with `load_credentials_from_file()`. After
        credentials are loaded from a file, an automatic re-login saves the new
        token back to that file. When loading credentials, the current working
        directory and home directory are checked for the token file if no path is
        provided. When saving credentials, if no path is provided, they are saved
        to the file they were loaded from, or `.vesync_auth` in the current
        working directory.
    """

    __slots__ = (
        '_auth_generation',
        '_credential_generation',
        '_credentials',
        '_last_credential_reset',
        '_new_backup_code',
        '_password',
        '_pending_2fa',
        '_token_file_lock',
        '_token_file_path',
        '_username',
        'manager',
    )

    def __init__(
        self,
        manager: VeSync,
        username: str,
        password: str,
        country_code: str = DEFAULT_REGION,
    ) -> None:
        """Initialize VeSync Authentication Manager."""
        self.manager = manager
        self._username = username
        self._password = password
        country_code = country_code.upper()
        region = 'US' if country_code in NON_EU_COUNTRY_CODES else 'EU'
        self._credentials = _Credentials(country_code, region)
        self._auth_generation = 0
        self._credential_generation = 0
        self._last_credential_reset = 0
        self._pending_2fa: TwoFactorChallenge | None = None
        self._new_backup_code: str | None = None
        self._token_file_lock = Lock()
        self._token_file_path: Path | None = None

    @property
    def pending_2fa(self) -> TwoFactorChallenge | None:
        """Return the current challenge, if login needs a second factor."""
        return self._pending_2fa

    @property
    def new_backup_code(self) -> str | None:
        """Return the replacement backup code issued during this login, if any."""
        return self._new_backup_code

    @property
    def credentials_saved(self) -> bool:
        """Return whether credentials have been saved to file."""
        return self._token_file_path is not None and self._token_file_path.exists()

    @property
    def token(self) -> str:
        """Return VeSync API token."""
        token = self._credentials.token
        if token is None:
            raise AttributeError(
                'Token not set, run VeSync.login or VeSync.set_token method'
            )
        return token

    @property
    def account_id(self) -> str:
        """Return VeSync account ID."""
        account_id = self._credentials.account_id
        if account_id is None:
            raise AttributeError(
                'Account ID not set, run VeSync.login or VeSync.set_token method'
            )
        return account_id

    @property
    def country_code(self) -> str:
        """Return country code."""
        return self._credentials.country_code

    @country_code.setter
    def country_code(self, value: str) -> None:
        """Set country code."""
        self._credentials = self._credentials._replace(country_code=value.upper())

    @property
    def current_region(self) -> str:
        """Return current region."""
        return self._credentials.current_region

    @property
    def is_authenticated(self) -> bool:
        """Check if user is authenticated."""
        credentials = self._credentials
        return credentials.token is not None and credentials.account_id is not None

    def _reset_login_state(self, *, clear_backup_code: bool = True) -> None:
        """Invalidate earlier login attempts and discard their challenge."""
        self._auth_generation += 1
        self._pending_2fa = None
        if clear_backup_code:
            self._new_backup_code = None

    def _ensure_retry_allowed(
        self, generation: int, *, cause: VeSyncError | None = None
    ) -> None:
        """Allow token renewal, but never retry across a clear or account switch."""
        if generation < self._last_credential_reset:
            raise VeSyncTokenError('Credentials changed during request') from cause
        if not self.is_authenticated:
            raise VeSyncTokenError('Not authenticated') from cause

    def _ensure_auth_generation(self, generation: int) -> None:
        """Abort an in-flight login if credentials were replaced or cleared."""
        if self._auth_generation != generation:
            msg = 'Authentication credentials changed while login was in progress'
            raise VeSyncLoginError(msg)

    def _store_credentials(self, credentials: _Credentials) -> None:
        """Publish all four fields together and invalidate retries across accounts."""
        self._credential_generation += 1
        if (
            credentials.account_id is None
            or credentials.account_id != self._credentials.account_id
        ):
            self._last_credential_reset = self._credential_generation
        self._credentials = credentials

    def _replace_credentials(self, credentials: _Credentials) -> None:
        """Invalidate pending logins when the caller sets or clears credentials."""
        self._reset_login_state()
        self._store_credentials(credentials)
        # pylint: disable-next=protected-access
        self.manager._credentials_changed()  # noqa: SLF001

    def set_credentials(
        self,
        token: str,
        account_id: str,
        country_code: str,
        region: str,
    ) -> None:
        """Set authentication credentials and mark the manager as logged in.

        Args:
            token: Authentication token
            account_id: Account ID
            country_code: Country code in ISO 3166 Alpha-2 format
            region: Current region code, `US` or `EU` (case-sensitive). It
                selects the API URL, so any other value raises KeyError when a
                request is sent.
        """
        self._replace_credentials(
            _Credentials(country_code.upper(), region, token, account_id)
        )

    async def reauthenticate(self) -> bool:
        """Re-authenticate using stored username and password.

        The current credentials stay in place while the login runs, and also if
        it fails, so requests can still be built and the login tried again. They
        are replaced when the login succeeds.

        Returns:
            True if re-authentication successful. A failed login raises instead.

        Raises:
            VeSyncInvalidCredentialsError: If the username or password is rejected
            VeSyncTwoFactorRequiredError: If login needs a verification code
            VeSyncLoginError: If login fails for another reason
            VeSyncAPIResponseError: If API response is invalid
            VeSyncServerError: If server returns an error
        """
        # pylint: disable=protected-access
        async with self.manager._reauth_lock:  # noqa: SLF001
            return await self.manager._run_login_unlocked(  # noqa: SLF001
                reauthenticate=True
            )

    async def _reauthenticate_unlocked(self) -> bool:
        """Run re-authentication while the caller holds `manager._reauth_lock`."""
        had_saved_credentials = self.credentials_saved
        success = await self._login_unlocked(clear_backup_code=False)
        if had_saved_credentials:
            generation = self._auth_generation
            await self.save_credentials_to_file(self._token_file_path)
            self._ensure_auth_generation(generation)
        logger.debug(
            'Re-authentication successful for user: %s',
            LibraryLogger.redact_value(self._username),
        )
        return success

    async def load_credentials_from_file(
        self, file_path: str | Path | None = None
    ) -> bool:
        """Load credentials from token file if path is set.

        If no path is provided, it will try to load from the current working directory and
        then the user's home directory. Return False if a login overlaps the read
        or the credentials change before the read finishes.
        """
        # pylint: disable-next=protected-access
        reauth_lock = self.manager._reauth_lock  # noqa: SLF001
        if reauth_lock.locked():
            return False
        locations = [Path.cwd() / '.vesync_auth', Path.home() / '.vesync_auth']
        file_path_object: Path | None = None
        if file_path is None:
            for location in locations:
                if location.exists():
                    file_path_object = location
                    break
        else:
            file_path_object = Path(file_path)
        if not file_path_object or not file_path_object.exists():
            logger.debug('Credentials file not found: %s', file_path_object)
            return False

        def read_credentials() -> bytes:
            with self._token_file_lock:
                return file_path_object.read_bytes()

        generations = (self._auth_generation, self._credential_generation)
        try:
            contents = await asyncio.to_thread(read_credentials)
            if reauth_lock.locked() or generations != (
                self._auth_generation,
                self._credential_generation,
            ):
                return False
            data = orjson.loads(contents)
            token = data['token']
            account_id = data['account_id']
            country_code = data['country_code']
            region = data['current_region']
        except (orjson.JSONDecodeError, KeyError, TypeError, OSError) as exc:
            logger.warning('Failed to load credentials from file: %s', exc)
            return False
        if not all(
            isinstance(value, str) and value.strip()
            for value in (token, account_id, country_code, region)
        ):
            logger.debug('Incomplete credentials in token file')
            return False
        self.set_credentials(token, account_id, country_code, region.upper())
        self._token_file_path = file_path_object
        logger.debug('Credentials loaded from file: %s', file_path_object)
        return True

    def output_credentials_dict(self) -> dict[str, str] | None:
        """Output current credentials as a dictionary."""
        credentials = self._credentials
        if credentials.token is None or credentials.account_id is None:
            logger.debug('No credentials to output, not authenticated')
            return None
        return {
            'token': credentials.token,
            'account_id': credentials.account_id,
            'country_code': credentials.country_code,
            'current_region': credentials.current_region,
        }

    def output_credentials_json(self) -> str | None:
        """Output current authentication credentials as a JSON string."""
        credentials = self.output_credentials_dict()
        if credentials is None:
            return None
        try:
            return orjson.dumps(credentials).decode('utf-8')
        except orjson.JSONEncodeError as exc:
            logger.warning('Failed to serialize credentials: %s', exc)
            return None

    async def save_credentials_to_file(self, file_path: str | Path | None = None) -> None:
        """Save authentication credentials to file.

        Args:
            file_path (str | Path | None): The file to save to. If None, the
                credentials are saved to the file they were loaded from, or to
                `.vesync_auth` in the current working directory.
        """
        if file_path is not None:
            file_path_object = Path(file_path)
        elif self._token_file_path is not None:
            file_path_object = self._token_file_path
        else:
            logger.debug('No token file path set, saving to default location')
            file_path_object = Path.cwd() / '.vesync_auth'
        if not self.is_authenticated:
            logger.debug('No credentials to save, not authenticated')
            return

        def write_credentials() -> None:
            with self._token_file_lock:
                credentials = self.output_credentials_dict()
                while credentials is not None:
                    data = orjson.dumps(credentials).decode('utf-8')
                    try:
                        file_path_object.write_text(data, encoding='utf-8')
                    finally:
                        current = self.output_credentials_dict()
                        if current is None:
                            file_path_object.unlink(missing_ok=True)
                    if credentials == current:
                        logger.debug('Credentials saved to file: %s', file_path_object)
                        return
                    credentials = current

        try:
            await asyncio.to_thread(write_credentials)
        except (orjson.JSONEncodeError, OSError) as exc:
            logger.warning('Failed to save credentials to file: %s', exc)

    def clear_credentials(self) -> None:
        """Clear all stored credentials."""
        self._replace_credentials(self._credentials._replace(token=None, account_id=None))

        if self._token_file_path is not None:
            try:
                self._token_file_path.unlink(missing_ok=True)
            except OSError as exc:
                logger.warning('Failed to delete token file: %s', exc)
            else:
                logger.debug('Token file cleared: %s', self._token_file_path)

    async def login(self) -> bool:
        """Log into VeSync server using the username and password.

        Returns:
            True if login successful. A failed login raises instead.

        Raises:
            VeSyncInvalidCredentialsError: If the username or password is rejected
            VeSyncTwoFactorRequiredError: If login needs a verification code
            VeSyncLoginError: If login fails for another reason, or no username
                or password is set
            VeSyncAPIResponseError: If API response is invalid
            VeSyncServerError: If server returns an error
        """
        # pylint: disable=protected-access
        async with self.manager._reauth_lock:  # noqa: SLF001
            return await self.manager._run_login_unlocked(  # noqa: SLF001
                reauthenticate=False
            )

    async def _login_unlocked(self, *, clear_backup_code: bool = True) -> bool:
        """Run password login while the caller holds `manager._reauth_lock`."""
        self._reset_login_state(clear_backup_code=clear_backup_code)
        if self._username and self._password:
            generation = self._auth_generation
            try:
                return await self._login_with_credentials()
            except VeSyncInvalidCredentialsError:
                self._ensure_auth_generation(generation)
                raise

        raise VeSyncLoginError(
            'No valid authentication method available. '
            'Provide either username/password or valid token/account_id.'
        )

    async def _login_with_credentials(self) -> bool:
        """Login using username and password.

        Returns:
            True if login successful

        Raises:
            VeSyncLoginError: If login fails
            VeSyncAPIResponseError: If API response is invalid
            VeSyncServerError: If the API returns a server error, an HTTP status
                other than 200 or a rate limit error, or can't be reached
        """
        if not isinstance(self._username, str) or len(self._username) == 0:
            raise VeSyncLoginError('Username must be a non-empty string')

        if not isinstance(self._password, str) or len(self._password) == 0:
            raise VeSyncLoginError('Password must be a non-empty string')

        try:
            request = RequestGetTokenModel(
                email=self._username,
                method=AUTH_METHOD_CREDENTIALS,
                password=self._password,
            )
            auth_code = await self._get_authorization_code(request)
            await self._exchange_authorization_code(auth_code)
            logger.debug(
                'Login successful for user: %s',
                LibraryLogger.redact_value(self._username),
            )
        except (VeSyncLoginError, VeSyncAPIResponseError, VeSyncServerError):
            raise
        except (VeSyncAPIStatusCodeError, VeSyncRateLimitError) as exc:
            # The API refused the request, not the credentials.
            raise VeSyncServerError(str(exc)) from exc
        except Exception as exc:
            msg = f'Unexpected error during login: {exc}'
            raise VeSyncLoginError(msg) from exc
        return True

    def _require_challenge(self) -> TwoFactorChallenge:
        """Return the challenge for this login or reject an out-of-order call."""
        if self._pending_2fa is None:
            raise VeSyncLoginError('No pending two-factor challenge. Call login() first.')
        return self._pending_2fa

    async def send_2fa_email_code(self) -> str | None:
        """Ask VeSync to send a code to the account email.

        Returns:
            The verified email address if VeSync includes it in the response.

        Raises:
            VeSyncLoginError: If no challenge is pending or email is unavailable.
            VeSyncTwoFactorError: If VeSync reports a known 2FA or challenge token error.
            VeSyncAPIResponseError: If the response is malformed.
            VeSyncAPIStatusCodeError: If the HTTP status is not 200.
            VeSyncRateLimitError: If the API rate limit is reached.
            VeSyncTokenError: If the API reports an access token error.
            VeSyncServerError: If the server returns an error.
        """
        return await self.manager.send_2fa_email_code()

    async def _send_2fa_email_code_unlocked(self) -> str | None:
        """Send an email code while the caller holds `manager._reauth_lock`."""
        challenge = self._require_challenge()
        if TwoFactorAuthMethod.EMAIL not in challenge.methods:
            raise VeSyncLoginError('Email verification is unavailable for this login')
        self._auth_generation += 1
        request = RequestSendVerifyEmailCodeModel(
            email=challenge.email,
            bizToken=challenge.biz_token,
            userCountryCode=self.country_code,
        )
        data = await self._call_account_auth(request)
        response = Helpers.model_maker(
            logger, ResponseSendVerifyEmailCodeModel, request.method, data
        )
        if response is None:
            raise VeSyncAPIResponseError('Invalid email verification response')
        return response.result.verifiedEmail if response.result else None

    async def complete_2fa_login(
        self, code: str, method: TwoFactorAuthMethod | str | None = None
    ) -> bool:
        """Verify a second factor and exchange the authorization code for a token.

        Args:
            code: Verification code, including any leading zeros.
            method: An offered method. Defaults to the first one VeSync returned.

        Returns:
            True if login succeeds.

        Raises:
            VeSyncLoginError: If no challenge is pending or the input is invalid.
            VeSyncTwoFactorError: If VeSync reports a known 2FA or challenge token error.
            VeSyncAPIResponseError: If the response is malformed.
            VeSyncAPIStatusCodeError: If the HTTP status is not 200.
            VeSyncRateLimitError: If the API rate limit is reached.
            VeSyncTokenError: If the API reports an access token error.
            VeSyncServerError: If the server returns an error.
        """
        return await self.manager.complete_2fa_login(code, method)

    async def _complete_2fa_login_unlocked(
        self, code: str, method: TwoFactorAuthMethod | str | None = None
    ) -> bool:
        """Complete 2FA login while the caller holds `manager._reauth_lock`."""
        had_saved_credentials = self.credentials_saved
        challenge = self._require_challenge()
        if not isinstance(code, str) or not (code := code.strip()):
            raise VeSyncLoginError('Verification code must be a non-empty string')
        if method is None:
            method = challenge.methods[0]
        if method not in challenge.methods:
            raise VeSyncLoginError('Verification method unavailable for this login')
        self._auth_generation += 1
        generation = self._auth_generation
        self._new_backup_code = None
        selected = TwoFactorAuthMethod(method)
        request = RequestAuthBy2faModel(
            bizToken=challenge.biz_token,
            mfaMethod=selected,
            userCountryCode=self.country_code,
            emailCode=code if selected == TwoFactorAuthMethod.EMAIL else None,
            otpCode=code if selected == TwoFactorAuthMethod.OTP else None,
            backupCode=code if selected == TwoFactorAuthMethod.BACKUP_CODE else None,
        )
        auth_code = await self._get_authorization_code(request)
        try:
            await self._exchange_authorization_code(auth_code)
        except (ValueError, KeyError) as exc:
            self._ensure_auth_generation(generation)
            raise VeSyncAPIResponseError('Invalid login response format') from exc
        if had_saved_credentials:
            await self.save_credentials_to_file(self._token_file_path)
            self._ensure_auth_generation(generation)
        logger.debug(
            'Two-factor login successful for user: %s',
            LibraryLogger.redact_value(self._username),
        )
        return True

    async def set_device_trust(
        self, trusted: bool = True, *, device_id: str | None = None
    ) -> bool:
        """Trust a login device or revoke its trust for this account.

        Args:
            trusted: True to trust the device, False to revoke trust.
            device_id: Login device ID. Defaults to this client's `TERMINAL_ID`.

        Returns:
            True if VeSync accepts the request.

        Raises:
            VeSyncLoginError: If the arguments are invalid or login is required.
            VeSyncInvalidCredentialsError: If re-login rejects the username or password.
            VeSyncTwoFactorRequiredError: If automatic re-login needs a second factor.
            VeSyncTokenError: If credentials are cleared, the account changes,
                re-login fails, or VeSync rejects the new token.
            VeSyncAPIResponseError: If VeSync rejects the request or the response
                is malformed.
            VeSyncServerError: If the server returns an error.
        """
        if not isinstance(trusted, bool):
            raise VeSyncLoginError('Trusted flag must be a boolean')
        if device_id is None:
            device_id = TERMINAL_ID
        if not isinstance(device_id, str) or not (device_id := device_id.strip()):
            raise VeSyncLoginError('Device ID must be a non-empty string')
        credentials = self._credentials
        if not credentials.token or not credentials.account_id:
            raise VeSyncLoginError('Not logged in to VeSync')

        status = DeviceTrustStatus.TRUSTED if trusted else DeviceTrustStatus.UNTRUSTED
        request = RequestTrustDeviceModel(
            token=credentials.token,
            accountID=credentials.account_id,
            userCountryCode=credentials.country_code,
            deviceId=device_id,
            trustStatus=status,
        )
        data, _ = await self.manager.async_call_api(
            ACCOUNT_DATA_MANAGE_PATH + request.method, 'post', json_object=request
        )
        if data is None:
            raise VeSyncAPIResponseError(
                'Error receiving response to trust device request'
            )
        code = data.get('code')
        if isinstance(code, bool) or not isinstance(code, int) or code != 0:
            error_info = ErrorCodes.get_error_info(code, data.get('msg') or None)
            msg = f'Trust device request failed: {error_info.message}'
            raise VeSyncAPIResponseError(msg)
        if Helpers.model_maker(logger, ResponseCodeModel, request.method, data) is None:
            raise VeSyncAPIResponseError('Invalid trust device response')
        return True

    async def _call_account_auth(
        self,
        request: RequestGetTokenModel
        | RequestAuthBy2faModel
        | RequestSendVerifyEmailCodeModel,
    ) -> dict:
        """Send an account request and handle errors that need the current challenge."""
        generation = self._auth_generation
        data, _ = await self.manager.async_call_api(
            ACCOUNT_AUTH_PATH + request.method, 'post', json_object=request
        )
        self._ensure_auth_generation(generation)
        if data is None:
            raise VeSyncAPIResponseError('Error receiving response to auth request')
        if data.get('code') == 0:
            return data
        api_msg = data.get('msg') or None
        password_login = isinstance(request, RequestGetTokenModel)
        error = ErrorCodes.get_error_info(
            data.get('code'), None if password_login else api_msg
        )
        if password_login:
            if error.error_type == ErrorTypes.TWO_FACTOR_REQUIRED:
                return data
        elif error.error_type in (
            ErrorTypes.BIZ_TOKEN_ERROR,
            ErrorTypes.TWO_FACTOR_ERROR,
        ):
            if error.error_type == ErrorTypes.BIZ_TOKEN_ERROR:
                self._pending_2fa = None
            raise VeSyncTwoFactorError(error)
        msg = f'Authentication failed - {error.message}'
        if password_login and api_msg:
            msg += f' ({api_msg})'
        raise VeSyncLoginError(msg)

    async def _get_authorization_code(
        self,
        request: RequestGetTokenModel | RequestAuthBy2faModel,
    ) -> str:
        """Obtain an authorization code or pause login for a second factor."""
        data = await self._call_account_auth(request)
        response = Helpers.model_maker(logger, ResponseLoginModel, request.method, data)
        if response is None or not isinstance(response.result, RespGetTokenResultModel):
            raise VeSyncAPIResponseError('Invalid authentication response format')

        result = response.result
        if response.code != 0:
            supported = {method.value: method for method in TwoFactorAuthMethod}
            methods = tuple(
                dict.fromkeys(
                    supported[name]
                    for name in result.mfaMethodList or ()
                    if name in supported
                )
            )
            if not methods:
                raise VeSyncAPIResponseError('No supported two-factor methods')
            challenge = TwoFactorChallenge(
                biz_token=_require_login_field(result.bizToken, 'challenge token'),
                methods=methods,
                email=self._username,
                account_id=result.accountID,
            )
            self._pending_2fa = challenge
            raise VeSyncTwoFactorRequiredError(challenge)
        if isinstance(request, RequestAuthBy2faModel):
            self._pending_2fa = None
            if result.newBackupCode and result.newBackupCode.strip():
                self._new_backup_code = result.newBackupCode
        _require_login_field(result.accountID, 'account ID')
        return _require_login_field(result.authorizeCode, 'authorization code')

    async def _exchange_authorization_code(
        self,
        auth_code: str,
        redirect: RespLoginTokenResultModel | None = None,
    ) -> None:
        """Exchange authorization code for access token.

        Args:
            auth_code: Authorization code from first auth step
            redirect: Cross-region response used only for this exchange.

        Raises:
            VeSyncLoginError: If login fails
            VeSyncAPIResponseError: If API response is invalid
        """
        region = redirect.currentRegion if redirect else self.current_region
        request_login = RequestLoginTokenModel(
            method='loginByAuthorizeCode4Vesync',
            authorizeCode=auth_code,
            bizToken=redirect.bizToken if redirect else None,
            userCountryCode=redirect.countryCode if redirect else self.country_code,
            regionChange='lastRegion' if redirect else None,
        )

        generation = self._auth_generation
        resp_dict, _ = await self.manager.async_call_api(
            '/user/api/accountManage/v1/loginByAuthorizeCode4Vesync',
            'post',
            json_object=request_login,
            region=region,
        )
        self._ensure_auth_generation(generation)

        if resp_dict is None:
            raise VeSyncAPIResponseError('Error receiving response to login request')

        try:
            response_model = ResponseLoginModel.from_dict(resp_dict)

            if not isinstance(response_model.result, RespLoginTokenResultModel):
                raise VeSyncAPIResponseError('Invalid login response format')

            if response_model.code != 0:
                error_info = ErrorCodes.get_error_info(resp_dict.get('code'))

                # Handle cross region error by retrying with new region
                if error_info.error_type == ErrorTypes.CROSS_REGION:
                    result = response_model.result
                    logger.debug(
                        'Cross-region error, retrying with country: %s',
                        result.countryCode,
                    )
                    return await self._exchange_authorization_code(auth_code, result)

                resp_message = resp_dict.get('msg')
                if resp_message is not None:
                    error_info.message = f'{error_info.message} ({resp_message})'

                msg = f'Login failed - {error_info.message}'

                # Raise appropriate exception based on error type
                if error_info.error_type == ErrorTypes.SERVER_ERROR:
                    raise VeSyncServerError(msg)
                raise VeSyncLoginError(msg)

            result = response_model.result
            self._store_credentials(
                _Credentials(result.countryCode, region, result.token, result.accountID)
            )

        except (MissingField, UnserializableDataError) as exc:
            logger.debug('Error parsing login response: %s', exc)
            raise VeSyncAPIResponseError('Error parsing login response') from exc

    def __repr__(self) -> str:
        """Return string representation of VeSyncAuth."""
        return (
            f'VeSyncAuth(username={self._username!r}, '
            f'country_code={self.country_code!r}, '
            f'authenticated={self.is_authenticated})'
        )
