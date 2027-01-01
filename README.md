# FRITZ! Smart Home – IP-Symcon

Module for FRITZ!DECT sockets and FRITZ!Smart Thermo 302 using AVM AHA HTTP API.

## Configuration

Install this repository in IP-Symcon Module Control, create one **FRITZ! Smart Home** instance per FRITZ!Box. Configure **SecretsManager Instance ID** (default `47118`) and **SecretsManager Key** (default `FB-DSL`). The SecretsManager's `SEC_GetSecret($instanceId, $key)` must return JSON with `IP`, `User`, and `PW`. Example *without credentials*: `{"IP":"192.168.20.1","User":"symcon","PW":"<secret>"}`. Use a different key for every box. No credentials are stored in instance properties or logs.

Set polling interval and enable the instance. Click **Discover now** or wait for the next poll. Every discovered device gets a dedicated **Dummy instance** below the FRITZ! Smart Home module instance. The Dummy is named exactly as in the FRITZ!Box. Socket and thermostat variables appear beneath it and use stable AIN-derived identifiers; AVM device renames update the Dummy name without creating new instances. Existing variables directly below the module are moved to their Dummy instances while retaining their object IDs and archive history. An internal hidden action script forwards switching and thermostat changes to the module.

### Sockets
Switch state, power (W), energy (kWh) and device temperature when supplied by the API.

### Thermostats
Actual and target temperature, comfort/economy temperature, battery percent/low status, online state and operating mode. Target temperature is actionable (8–28°C in 0.5°C steps). `Mode` actions: 0 = Automatic target restore (comfort setpoint), 1 = OFF (frost protection), 2 = ON (maximum heat). Use `Setpoint` to apply a manual target.

## Notes

* Device data requires connectivity and suitable device features. Unavailable measurements remain unchanged rather than being falsely zeroed.
* Login supports AVM legacy Challenge-Response. On failed login, inspect the `Last Error` and `Debug` variables. HTTP credentials/SIDs are never logged.
* This is an initial implementation. Test switching and thermostat control on a non-critical device before relying on it for unattended heating.
* AVM documentation: [AHA HTTP Interface](https://fritz.com/fileadmin/user_upload/Global/Service/Schnittstellen/AHA-HTTP-Interface.pdf).

## Set all thermostat target temperatures

Call from any IP-Symcon PHP script:

```php
$result = FSH_SetAllThermostatsTemperature($instanceID, 21.0);
echo $result; // JSON listing successful and failed thermostat updates
```

Accepted values: 8–28°C in 0.5°C increments. The method discovers HKR thermostats belonging to this FRITZ!Box, skips offline devices, issues `sethkrtsoll`, and verifies with `gethkrtsoll`. Each configured FRITZ!Box requires its own module instance; the call targets only the given instance.

## HTTPS passkey control page and Alarm Portal

The module creates one webhook per enabled instance: `/hook/fritz_smart_<InstanceID>`.
For example, instance `14706` uses `/hook/fritz_smart_14706` and instance `17688` uses `/hook/fritz_smart_17688`.
Open these **on the HTTPS origin configured in SecretsManager** (not via the FRITZ!Box IP address).

In the FRITZ module configuration, enable **Passkey-protected control page** and select **SecretsManager passkey portal**. The default `VaultInstanceID = 0` selects the only eligible portal-enabled vault; set the ID explicitly when several vaults exist. This authentication instance is independent from `SecretsManagerID` / `SecretKey`, which supply FRITZ!Box credentials.

For installation, update this module in Symcon Module Control, apply both FRITZ! module instances and click **Repair / register control webhook** if the hook has not appeared. The registration is deferred until after `ApplyChanges` to avoid modifying WebhookControl during module lifecycle execution.

The page includes:

- Live socket status, switching controls, power and energy readings (when supported).
- Thermostat current/target temperatures, battery/window state and setpoint control (8–28°C, 0.5°C steps).
- Buttons for heating off, maximum heat and the saved comfort temperature; **Comfort is not the AVM weekly schedule mode**.
- Bulk temperature setting for all online thermostats on **this instance's FRITZ!Box only**, requiring confirmation.
- Explicit refresh and per-command confirmation / error feedback.

**Security:** Page GET, state JSON and POST commands require a valid `SEC_IsPortalAuthenticated` session. HTTPS portal-origin checks, same-origin POST validation, session-cookie-bound HMAC CSRF tokens, a strict command/device allowlist, content limits, no-store responses, and Content Security Policy apply. If the vault is unavailable or invalid, commands fail closed. Credentials and SIDs never appear in HTML or JSON.

The accompanying `fisart/MyAlarmSystem` AlarmPortal update automatically shows each registered FRITZ! module in a dedicated **Smart Home** section. Update **both** repositories. No manual `AdditionalPages` entry is required. Refresh the Alarm Portal after installing the modules.

**Deployment note:** This is a code-level integration; test authentication and physical switching in your Symcon installation before relying on the page during travel.

## AVM thermostat battery reporting

The `getdevicelistinfos` AHA XML describes battery percentage (`0`–`100`) and low-battery status as optional child elements of `<device>`. Some FRITZ!OS revisions also place these under `<hkr>`. The module and HTTPS device dashboard now read **device-level battery first** and fall back to **HKR-level battery** when the former is absent or invalid.

- A genuine `<battery>100</battery>` is displayed as **100%**.
- An explicit `<battery>0</battery>` is displayed as **0%**.
- A missing/empty/invalid value is **unknown**, never inferred as 0% or 100% from `batterylow`.
- `Battery reading available` below the thermostat Dummy is `true` only when the current poll returned a valid percentage. When unavailable, the existing numeric battery value is retained as the **last received value**, and the dashboard shows `—` rather than a misleading 0%.
- The `Battery low` Boolean is updated only when a valid explicit low-battery flag exists. `DebugEnabled` records whether the percentage came from the `device` or `hkr` element.

Regression scenarios reside in `tests/battery_parsing.php` and are executed by GitHub Actions alongside PHP lint. After updating the module, run `FSH_Poll(14706)` / `FSH_Poll(17688)` or await normal polling, then inspect `Battery %` and `Battery reading available` below each thermostat.

## Web switching diagnostics (0.1.4 / build 5)

Enable **DebugEnabled** on the FRITZ! Smart Home instance and retry the switch from the HTTPS page. In the IP-Symcon log, filter for `FRITZ! Smart Home #<instance ID>` and `Web POST`. Each POST has a random request ID (also returned in `X-Fritz-Request-ID`), tracing passkey authorization, request origin/CSRF checks, JSON decoding, AHA login, device matching, command response, switch read-back and final HTTP status. Device identifiers are hashed; credentials, cookies, tokens, request bodies and raw AVM responses are not logged. Ordinary GET and inventory polling do not produce new trace lines. If no request trace appears, check that DebugEnabled is on and inspect the browser's network status for the POST; the request may never have reached the module. Disable DebugEnabled when finished if no longer needed.

### Compatibility fix (0.1.5 / build 6)

The Symcon web server may supply the JSON media type in `HTTP_CONTENT_TYPE` instead of `CONTENT_TYPE`. The webhook accepts either alias, including a charset parameter, and rejects missing, malformed, non-JSON or conflicting media types. The POST trace records which alias was accepted or rejected without recording its raw value. Berlin Production instance 14706 previously returned HTTP 415 after successful passkey and CSRF validation, so the AVM command was never sent.

## Socket energy measurements (0.1.6 / build 7)

Each socket card shows current power (W), today’s consumption, rolling last 30 days, and total accumulated consumption (kWh), in addition to switch state and temperature. Current power and total come directly from FRITZ!Box AHA (mW and Wh converted to W and kWh). Period consumption is calculated from the existing archived `EnergyKWh` counter for the same AIN: current meter reading minus the last recorded reading at or before the boundary. Today starts at midnight in the Symcon site timezone; the rolling period is 30 × 24 hours. Raw archive changes are checked for counter decreases/resets; missing history, ambiguity, resets, malformed data or incomplete bounded reads yield an em dash, not a fabricated zero. History is read only for the GET state page, never for switching commands; archive settings, data and meter counters remain unchanged. If a newly added socket has no logged counter history, enable logging in Archive Control and allow time to accumulate history.
