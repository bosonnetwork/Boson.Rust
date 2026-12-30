use boson_api::{
    cbor::{self, Value},
    Id,
};
use crate::Role;
use super::ChannelMembersRole;

#[test]
fn test_serde() {
    let members_role = ChannelMembersRole::new(
        vec![Id::default()],
        Role::Moderator
    );
    let value = cbor::to_value(&members_role).unwrap();
    let Value::Map(fields) = &value else {
        panic!("channel member role must serialize as a map");
    };
    assert_eq!(
        fields
            .iter()
            .find(|(key, _)| *key == Value::Text("r".to_string()))
            .map(|(_, value)| value),
        Some(&Value::Integer(1i32.into()))
    );

    let encoded = cbor::to_vec(&members_role).unwrap();
    let decoded = cbor::from_slice::<ChannelMembersRole>(&encoded).unwrap();
    assert_eq!(decoded, members_role);
}
