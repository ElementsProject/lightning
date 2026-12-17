use anyhow::{anyhow, bail};
use chrono::{Duration, Utc};
use cln_lsps::proto::lsps2::{
    Lsps2PolicyGetChannelCapacityRequest, Lsps2PolicyGetChannelCapacityResponse,
    Lsps2PolicyGetInfoRequest, Lsps2PolicyGetInfoResponse, PolicyOpeningFeeParams,
};
use cln_plugin::options::{self, DefaultIntegerConfigOption};
use lsps_types::lsps0::{Msat, Ppm};

const OPTION_MIN_FEE_MSAT: DefaultIntegerConfigOption = options::ConfigOption::new_i64_with_default(
    "lsps2-policy-min-fee-msat",
    1_000,
    "Minimum opening fee in millisatoshis charged by the LSP",
);

const OPTION_PROPORTIONAL_PPM: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-proportional-ppm",
        0,
        "Proportional opening fee in parts-per-million of the payment size",
    );

const OPTION_VALID_UNTIL_HOURS: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-valid-until-hours",
        1,
        "Number of hours for which the offered fee parameters are valid",
    );

const OPTION_MIN_LIFETIME: DefaultIntegerConfigOption = options::ConfigOption::new_i64_with_default(
    "lsps2-policy-min-lifetime",
    144,
    "Minimum channel lifetime in blocks that the LSP guarantees",
);

const OPTION_MAX_CLIENT_TO_SELF_DELAY: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-max-client-to-self-delay",
        2016,
        "Maximum to_self_delay (in blocks) accepted from the client",
    );

const OPTION_MIN_PAYMENT_SIZE_MSAT: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-min-payment-size-msat",
        1_000,
        "Minimum payment size in millisatoshis that will trigger a JIT channel opening",
    );

const OPTION_MAX_PAYMENT_SIZE_MSAT: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-max-payment-size-msat",
        5_000_000_000,
        "Maximum payment size in millisatoshis that will trigger a JIT channel opening, must be less than lsps2-policy-channel-capacity-msat",
    );

const OPTION_CHANNEL_CAPACITY_MSAT: DefaultIntegerConfigOption =
    options::ConfigOption::new_i64_with_default(
        "lsps2-policy-channel-capacity-msat",
        10_000_000_000,
        "Channel capacity in millisatoshis to open for JIT channel requests, must be a whole number of satoshis",
    );

#[derive(Clone)]
struct State {
    min_fee_msat: Msat,
    proportional: Ppm,
    valid_until_hours: i64,
    min_lifetime: u32,
    max_client_to_self_delay: u32,
    min_payment_size_msat: Msat,
    max_payment_size_msat: Msat,
    channel_capacity_msat: u64,
}

#[allow(clippy::too_many_arguments)]
fn build_state(
    min_fee_msat: i64,
    proportional: i64,
    valid_until_hours: i64,
    min_lifetime: i64,
    max_client_to_self_delay: i64,
    min_payment_size_msat: i64,
    max_payment_size_msat: i64,
    channel_capacity_msat: i64,
) -> Result<State, anyhow::Error> {
    if min_fee_msat < 0 {
        bail!(
            "`{}` must be non-negative, got {}",
            OPTION_MIN_FEE_MSAT.name,
            min_fee_msat
        );
    }
    if !(0..=1_000_000).contains(&proportional) {
        bail!(
            "`{}` must be between 0 and 1000000, got {}",
            OPTION_PROPORTIONAL_PPM.name,
            proportional
        );
    }
    if valid_until_hours <= 0 {
        bail!(
            "`{}` must be positive, got {}",
            OPTION_VALID_UNTIL_HOURS.name,
            valid_until_hours
        );
    }
    if Duration::try_hours(valid_until_hours).is_none() {
        bail!(
            "`{}` is out of range, got {}",
            OPTION_VALID_UNTIL_HOURS.name,
            valid_until_hours
        );
    }
    if !(0..=i64::from(u32::MAX)).contains(&min_lifetime) {
        bail!(
            "`{}` must be between 0 and {}, got {}",
            OPTION_MIN_LIFETIME.name,
            u32::MAX,
            min_lifetime
        );
    }
    if !(0..=i64::from(u32::MAX)).contains(&max_client_to_self_delay) {
        bail!(
            "`{}` must be between 0 and {}, got {}",
            OPTION_MAX_CLIENT_TO_SELF_DELAY.name,
            u32::MAX,
            max_client_to_self_delay
        );
    }
    if min_payment_size_msat < 0 {
        bail!(
            "`{}` must be non-negative, got {}",
            OPTION_MIN_PAYMENT_SIZE_MSAT.name,
            min_payment_size_msat
        );
    }
    if max_payment_size_msat <= min_payment_size_msat {
        bail!(
            "`{}` must be greater than `{}`, got {} <= {}",
            OPTION_MAX_PAYMENT_SIZE_MSAT.name,
            OPTION_MIN_PAYMENT_SIZE_MSAT.name,
            max_payment_size_msat,
            min_payment_size_msat
        );
    }
    if channel_capacity_msat <= 0 {
        bail!(
            "`{}` must be positive, got {}",
            OPTION_CHANNEL_CAPACITY_MSAT.name,
            channel_capacity_msat
        );
    }
    if channel_capacity_msat % 1_000 != 0 {
        bail!(
            "`{}` must be divisible by 1000 (whole satoshis), got {}",
            OPTION_CHANNEL_CAPACITY_MSAT.name,
            channel_capacity_msat
        );
    }
    if channel_capacity_msat <= max_payment_size_msat {
        bail!(
            "`{}` must be greater than `{}`, got {} <= {}",
            OPTION_CHANNEL_CAPACITY_MSAT.name,
            OPTION_MAX_PAYMENT_SIZE_MSAT.name,
            channel_capacity_msat,
            max_payment_size_msat
        );
    }

    Ok(State {
        min_fee_msat: Msat::from_msat(min_fee_msat as u64),
        proportional: Ppm::from_ppm(proportional as u32),
        valid_until_hours,
        min_lifetime: min_lifetime as u32,
        max_client_to_self_delay: max_client_to_self_delay as u32,
        min_payment_size_msat: Msat::from_msat(min_payment_size_msat as u64),
        max_payment_size_msat: Msat::from_msat(max_payment_size_msat as u64),
        channel_capacity_msat: channel_capacity_msat as u64,
    })
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    if let Some(plugin) = cln_plugin::Builder::new(tokio::io::stdin(), tokio::io::stdout())
        .option(OPTION_MIN_FEE_MSAT)
        .option(OPTION_PROPORTIONAL_PPM)
        .option(OPTION_VALID_UNTIL_HOURS)
        .option(OPTION_MIN_LIFETIME)
        .option(OPTION_MAX_CLIENT_TO_SELF_DELAY)
        .option(OPTION_MIN_PAYMENT_SIZE_MSAT)
        .option(OPTION_MAX_PAYMENT_SIZE_MSAT)
        .option(OPTION_CHANNEL_CAPACITY_MSAT)
        .rpcmethod(
            "lsps2-policy-getpolicy",
            "Returns the LSP fee policy used for LSPS2 JIT channel requests",
            on_getpolicy,
        )
        .rpcmethod(
            "lsps2-policy-getchannelcapacity",
            "Returns the channel capacity the LSP will open for a given JIT channel request",
            on_getchannelcapacity,
        )
        .configure()
        .await?
    {
        let state = match build_state(
            plugin.option(&OPTION_MIN_FEE_MSAT)?,
            plugin.option(&OPTION_PROPORTIONAL_PPM)?,
            plugin.option(&OPTION_VALID_UNTIL_HOURS)?,
            plugin.option(&OPTION_MIN_LIFETIME)?,
            plugin.option(&OPTION_MAX_CLIENT_TO_SELF_DELAY)?,
            plugin.option(&OPTION_MIN_PAYMENT_SIZE_MSAT)?,
            plugin.option(&OPTION_MAX_PAYMENT_SIZE_MSAT)?,
            plugin.option(&OPTION_CHANNEL_CAPACITY_MSAT)?,
        ) {
            Ok(state) => state,
            Err(e) => return plugin.disable(&e.to_string()).await,
        };

        let plugin = plugin.start(state).await?;
        plugin.join().await
    } else {
        Ok(())
    }
}

async fn on_getpolicy(
    p: cln_plugin::Plugin<State>,
    v: serde_json::Value,
) -> Result<serde_json::Value, anyhow::Error> {
    let _req: Lsps2PolicyGetInfoRequest = serde_json::from_value(v)?;

    let s = p.state();
    let offset = Duration::try_hours(s.valid_until_hours)
        .ok_or_else(|| anyhow!("`{}` is out of range", OPTION_VALID_UNTIL_HOURS.name))?;
    let valid_until = Utc::now()
        .checked_add_signed(offset)
        .ok_or_else(|| anyhow!("`{}` is out of range", OPTION_VALID_UNTIL_HOURS.name))?;

    let params = PolicyOpeningFeeParams {
        min_fee_msat: s.min_fee_msat,
        proportional: s.proportional,
        valid_until: valid_until.into(),
        min_lifetime: s.min_lifetime,
        max_client_to_self_delay: s.max_client_to_self_delay,
        min_payment_size_msat: s.min_payment_size_msat,
        max_payment_size_msat: s.max_payment_size_msat,
    };

    let res = Lsps2PolicyGetInfoResponse {
        policy_opening_fee_params_menu: vec![params],
        client_rejected: false,
    };
    Ok(serde_json::to_value(res)?)
}

async fn on_getchannelcapacity(
    p: cln_plugin::Plugin<State>,
    v: serde_json::Value,
) -> Result<serde_json::Value, anyhow::Error> {
    let _req: Lsps2PolicyGetChannelCapacityRequest = serde_json::from_value(v)?;

    // Always the configured capacity - 'build_state' guarantees it is above
    // the largest payment we advertise, so no request needs a bigger one
    let res = Lsps2PolicyGetChannelCapacityResponse {
        channel_capacity_msat: Some(p.state().channel_capacity_msat),
    };
    Ok(serde_json::to_value(res)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULTS: [i64; 8] = [
        1_000,          // min_fee_msat
        0,              // proportional
        1,              // valid_until_hours
        144,            // min_lifetime
        2016,           // max_client_to_self_delay
        1_000,          // min_payment_size_msat
        5_000_000_000,  // max_payment_size_msat
        10_000_000_000, // channel_capacity_msat
    ];

    fn build(v: [i64; 8]) -> Result<State, anyhow::Error> {
        build_state(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7])
    }

    fn with(idx: usize, val: i64) -> [i64; 8] {
        let mut v = DEFAULTS;
        v[idx] = val;
        v
    }

    fn assert_rejected(v: [i64; 8], option: &str) {
        let err = build(v).err().expect("should be rejected").to_string();
        assert!(err.contains(option), "`{err}` does not mention `{option}`");
    }

    #[test]
    fn defaults_are_valid() {
        let s = build(DEFAULTS).unwrap();
        assert_eq!(s.min_fee_msat, Msat::from_msat(1_000));
        assert_eq!(s.proportional, Ppm::from_ppm(0));
        assert_eq!(s.valid_until_hours, 1);
        assert_eq!(s.min_lifetime, 144);
        assert_eq!(s.max_client_to_self_delay, 2016);
        assert_eq!(s.min_payment_size_msat, Msat::from_msat(1_000));
        assert_eq!(s.max_payment_size_msat, Msat::from_msat(5_000_000_000));
        assert_eq!(s.channel_capacity_msat, 10_000_000_000);
    }

    #[test]
    fn defaults_match_options() {
        assert_eq!(OPTION_MIN_FEE_MSAT.default, DEFAULTS[0]);
        assert_eq!(OPTION_PROPORTIONAL_PPM.default, DEFAULTS[1]);
        assert_eq!(OPTION_VALID_UNTIL_HOURS.default, DEFAULTS[2]);
        assert_eq!(OPTION_MIN_LIFETIME.default, DEFAULTS[3]);
        assert_eq!(OPTION_MAX_CLIENT_TO_SELF_DELAY.default, DEFAULTS[4]);
        assert_eq!(OPTION_MIN_PAYMENT_SIZE_MSAT.default, DEFAULTS[5]);
        assert_eq!(OPTION_MAX_PAYMENT_SIZE_MSAT.default, DEFAULTS[6]);
        assert_eq!(OPTION_CHANNEL_CAPACITY_MSAT.default, DEFAULTS[7]);
    }

    #[test]
    fn min_fee() {
        assert!(build(with(0, 0)).is_ok());
        assert_rejected(with(0, -1), OPTION_MIN_FEE_MSAT.name);
    }

    #[test]
    fn proportional_bounds() {
        assert!(build(with(1, 0)).is_ok());
        assert!(build(with(1, 1_000_000)).is_ok());
        assert_rejected(with(1, -1), OPTION_PROPORTIONAL_PPM.name);
        assert_rejected(with(1, 1_000_001), OPTION_PROPORTIONAL_PPM.name);
    }

    #[test]
    fn valid_until_hours_bounds() {
        assert_rejected(with(2, 0), OPTION_VALID_UNTIL_HOURS.name);
        assert_rejected(with(2, -1), OPTION_VALID_UNTIL_HOURS.name);
        assert_rejected(with(2, i64::MAX), OPTION_VALID_UNTIL_HOURS.name);
    }

    #[test]
    fn u32_bounds() {
        let max = i64::from(u32::MAX);
        assert!(build(with(3, 0)).is_ok());
        assert!(build(with(3, max)).is_ok());
        assert_rejected(with(3, -1), OPTION_MIN_LIFETIME.name);
        assert_rejected(with(3, max + 1), OPTION_MIN_LIFETIME.name);

        assert!(build(with(4, 0)).is_ok());
        assert!(build(with(4, max)).is_ok());
        assert_rejected(with(4, -1), OPTION_MAX_CLIENT_TO_SELF_DELAY.name);
        assert_rejected(with(4, max + 1), OPTION_MAX_CLIENT_TO_SELF_DELAY.name);
    }

    #[test]
    fn payment_size_bounds() {
        assert!(build(with(5, 0)).is_ok());
        assert_rejected(with(5, -1), OPTION_MIN_PAYMENT_SIZE_MSAT.name);
        // max must be strictly greater than min
        assert_rejected(with(6, DEFAULTS[5]), OPTION_MAX_PAYMENT_SIZE_MSAT.name);
        assert_rejected(with(6, DEFAULTS[5] - 1), OPTION_MAX_PAYMENT_SIZE_MSAT.name);
    }

    #[test]
    fn channel_capacity_bounds() {
        assert_rejected(with(7, 0), OPTION_CHANNEL_CAPACITY_MSAT.name);
        assert_rejected(with(7, -1_000), OPTION_CHANNEL_CAPACITY_MSAT.name);
        // Must be whole satoshis
        assert_rejected(with(7, DEFAULTS[7] + 1), OPTION_CHANNEL_CAPACITY_MSAT.name);
    }

    #[test]
    fn channel_capacity_above_max_payment() {
        // Equal to the max payment size is not enough
        assert_rejected(with(7, DEFAULTS[6]), OPTION_CHANNEL_CAPACITY_MSAT.name);
        assert_rejected(
            with(7, DEFAULTS[6] - 1_000),
            OPTION_CHANNEL_CAPACITY_MSAT.name,
        );
        assert!(build(with(7, DEFAULTS[6] + 1_000)).is_ok());
    }
}
