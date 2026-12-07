//! Zeroizing derivation for census and stream inputs.
use airgraph_crypto::digest::derive32;
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::Value;
use zeroize::Zeroize;

pub fn erase_value(value: &mut Value) {
    match value {
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Text(text) => text.zeroize(),
        Value::Array(values) => {
            for value in values.iter_mut() {
                erase_value(value);
            }
            values.clear();
        }
        Value::Uint(number) => *number = 0,
        Value::Bool(boolean) => *boolean = false,
        Value::Null => {}
    }
}

pub fn derive_secret(label: &str, fields: Vec<Value>) -> Result<Secret<32>, CryptoError> {
    let mut value = Value::Array(fields);
    let result = derive32(label, &value);
    erase_value(&mut value);
    result
}
