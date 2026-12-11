use anyhow::anyhow;
use once_cell::sync::Lazy;
use parking_lot::{MappedMutexGuard, Mutex, MutexGuard};
use serde::{Deserialize, Deserializer};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::Arc;

static MGR: Lazy<PacketManager> = Lazy::new(PacketManager::new);

#[derive(Clone, PartialEq, Eq)]
pub struct HexBytes(Vec<u8>);

impl std::fmt::Debug for HexBytes {
    fn fmt(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt.write_fmt(format_args!("{:02X?}", self.0))
    }
}

#[allow(clippy::type_complexity)]
pub struct PacketCodec {
    encode: Box<dyn Fn(&dyn Any) -> anyhow::Result<Vec<u8>> + Sync + Send>,
    decode: Box<dyn Fn(&[u8]) -> anyhow::Result<GoveeBlePacket> + Sync + Send>,
    supported_skus: &'static [&'static str],
    type_id: TypeId,
}

impl PacketCodec {
    pub fn new<T: 'static>(
        supported_skus: &'static [&'static str],
        encode: impl Fn(&T) -> anyhow::Result<Vec<u8>> + 'static + Sync + Send,
        decode: impl Fn(&[u8]) -> anyhow::Result<GoveeBlePacket> + 'static + Sync + Send,
    ) -> Self {
        Self {
            encode: Box::new(move |any| {
                let type_id = TypeId::of::<T>();
                let value = any.downcast_ref::<T>().ok_or_else(|| {
                    anyhow!("cannot downcast to {type_id:?} in PacketCodec encoder")
                })?;
                (encode)(value)
            }),
            decode: Box::new(decode),
            supported_skus,
            type_id: TypeId::of::<T>(),
        }
    }
}

pub struct PacketManager {
    codec_by_sku: Mutex<HashMap<String, HashMap<TypeId, Arc<PacketCodec>>>>,
    all_codecs: Vec<Arc<PacketCodec>>,
}

impl PacketManager {
    fn map_for_sku(&self, sku: &str) -> MappedMutexGuard<'_, HashMap<TypeId, Arc<PacketCodec>>> {
        MutexGuard::map(self.codec_by_sku.lock(), |codecs| {
            codecs.entry(sku.to_string()).or_insert_with(|| {
                let mut map = HashMap::new();

                for codec in &self.all_codecs {
                    if codec.supported_skus.contains(&sku)
                        && map.insert(codec.type_id, codec.clone()).is_some()
                    {
                        eprintln!("Conflicting PacketCodecs for {sku} {:?}", codec.type_id);
                    }
                }

                map
            })
        })
    }

    fn resolve_by_sku(&self, sku: &str, type_id: &TypeId) -> anyhow::Result<Arc<PacketCodec>> {
        let map = self.map_for_sku(sku);

        map.get(type_id)
            .cloned()
            .ok_or_else(|| anyhow!("sku {sku} has no codec for type {type_id:?}"))
    }

    pub fn decode_for_sku(&self, sku: &str, data: &[u8]) -> GoveeBlePacket {
        let map = self.map_for_sku(sku);

        for codec in map.values() {
            if let Ok(value) = (codec.decode)(data) {
                return value;
            }
        }

        GoveeBlePacket::Generic(HexBytes(data.to_vec()))
    }

    pub fn encode_for_sku<T: 'static>(&self, sku: &str, value: &T) -> anyhow::Result<Vec<u8>> {
        let type_id = TypeId::of::<T>();
        let codec = self.resolve_by_sku(sku, &type_id)?;

        (codec.encode)(value)
    }

    pub fn new() -> Self {
        let mut all_codecs = vec![];

        macro_rules! encode_body {
            // Tail case: nothing to do
            ($target:expr,$input:expr,) => {};

            // Match a constant byte; emit it
            ($target:expr,$input:expr, $expected:literal, $($tail:tt)*) => {
                    $target.push($expected);
                    encode_body!($target, $input, $($tail)*);
            };

            // Match a field; emit it from the struct
            ($target:expr, $input:expr, $field_name:ident, $($tail:tt)*) => {
                    $input.$field_name.encode_param($target);
                    encode_body!($target, $input, $($tail)*);
            };
        }

        macro_rules! decode_body {
            // Tail case; verify that remaining bytes are zero
            ($target:expr, $data:expr,) => {
                while !$data.is_empty() {
                    anyhow::ensure!($data[0] == 0);
                    $data = &$data[1..];
                }
            };

            // Match a constant byte; check that it is what we expect
            ($target:expr, $data:expr, $expected:literal, $($tail:tt)*) => {
                    let maybe_byte = $data.get(0);
                    anyhow::ensure!(maybe_byte == Some(&$expected),"expected {} but got {maybe_byte:?}", $expected);
                    $data = &$data[1..];
                    decode_body!($target, $data, $($tail)*);
            };

            // Match a field; parse it into the struct
            ($target:expr, $data:expr, $field_name:ident, $($tail:tt)*) => {
                    let remain = $target.$field_name.decode_param($data)?;
                    $data = remain;
                    decode_body!($target, $data, $($tail)*);
            };
        }

        /// Helper for defining a PacketCodec.
        /// The first param is the list of SKUs which are known to support
        /// this packet.
        /// The second parameter is the name of the type which will be
        /// encoded into raw bytes when encoding. It must impl Default.
        /// The third parameter is the name of the GoveeBlePacket enum
        /// variant that holds that type.
        /// The subsequent parameters are rules that match the bytes
        /// in the packet when decoding, or form the bytes in the packet
        /// when encoding. They are listed in the same sequence that they
        /// have in the packet.
        macro_rules! packet {
            ($skus:expr, $struct:ident, $variant:ident, $($body:tt)*) => {
                PacketCodec::new(
                    $skus,
                    |input_value: &$struct| {
                        let mut bytes = vec![];
                        encode_body!(&mut bytes, input_value, $($body)*);
                        Ok(finish(bytes))
                    },
                    |data| {
                        let mut data = &data[0..data.len().saturating_sub(1)];
                        let mut value = $struct::default();
                        decode_body!(&mut value, data, $($body)*);
                        Ok(GoveeBlePacket::$variant(value))
                    }
                )
            }
        }

        all_codecs.push(packet!(
            &["H7160"],
            SetHumidifierMode,
            SetHumidifierMode,
            0x33,
            0x05,
            mode,
            param,
        ));
        all_codecs.push(packet!(
            &["H7160"],
            NotifyHumidifierMode,
            NotifyHumidifierMode,
            0xaa,
            0x05,
            0x00,
            mode,
            param,
        ));
        all_codecs.push(packet!(
            &["H7160"],
            HumidifierAutoMode,
            NotifyHumidifierAutoMode,
            0xaa,
            0x05,
            0x03,
            target_humidity,
        ));
        all_codecs.push(packet!(
            &["H7160"],
            NotifyHumidifierNightlightParams,
            NotifyHumidifierNightlight,
            0xaa,
            0x1b,
            on,
            brightness,
            r,
            g,
            b,
        ));
        all_codecs.push(packet!(
            &["H7160"],
            SetHumidifierNightlightParams,
            SetHumidifierNightlight,
            0x33,
            0x1b,
            on,
            brightness,
            r,
            g,
            b,
        ));
        all_codecs.push(PacketCodec::new(
            &["Generic:Light"],
            SetSceneCode::encode,
            SetSceneCode::decode,
        ));

        all_codecs.push(packet!(
            &["Generic:Light"],
            SetDevicePower,
            SetDevicePower,
            0x33,
            0x01,
            on,
        ));

        Self {
            codec_by_sku: Mutex::new(HashMap::new()),
            all_codecs: all_codecs.into_iter().map(Arc::new).collect(),
        }
    }
}

pub trait DecodePacketParam {
    fn decode_param<'a>(&mut self, data: &'a [u8]) -> anyhow::Result<&'a [u8]>;
    fn encode_param(&self, target: &mut Vec<u8>);
}

impl DecodePacketParam for u8 {
    fn decode_param<'a>(&mut self, data: &'a [u8]) -> anyhow::Result<&'a [u8]> {
        *self = *data.first().ok_or_else(|| anyhow!("EOF"))?;
        Ok(&data[1..])
    }

    fn encode_param(&self, target: &mut Vec<u8>) {
        target.push(*self);
    }
}

impl DecodePacketParam for u16 {
    fn decode_param<'a>(&mut self, data: &'a [u8]) -> anyhow::Result<&'a [u8]> {
        let lo = *data.first().ok_or_else(|| anyhow!("EOF"))?;
        let hi = *data.get(1).ok_or_else(|| anyhow!("EOF"))?;
        *self = ((hi as u16) << 8) | lo as u16;
        Ok(&data[2..])
    }

    fn encode_param(&self, target: &mut Vec<u8>) {
        let hi = (*self >> 8) as u8;
        let lo = (*self & 0xff) as u8;
        target.push(lo);
        target.push(hi);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SetHumidifierNightlightParams {
    pub on: bool,
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub brightness: u8,
}

impl From<NotifyHumidifierNightlightParams> for SetHumidifierNightlightParams {
    fn from(val: NotifyHumidifierNightlightParams) -> Self {
        SetHumidifierNightlightParams {
            on: val.on,
            r: val.r,
            g: val.g,
            b: val.b,
            brightness: val.brightness,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NotifyHumidifierNightlightParams {
    pub on: bool,
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub brightness: u8,
}

/// Data is offset by 128 with increments of 1%,
/// so 0% is 128, 100% is 228%
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetHumidity(u8);

impl From<TargetHumidity> for u8 {
    fn from(val: TargetHumidity) -> Self {
        val.0
    }
}

impl DecodePacketParam for TargetHumidity {
    fn decode_param<'a>(&mut self, data: &'a [u8]) -> anyhow::Result<&'a [u8]> {
        self.0.decode_param(data)
    }

    fn encode_param(&self, target: &mut Vec<u8>) {
        target.push(self.0);
    }
}

impl TargetHumidity {
    pub fn as_percent(&self) -> u8 {
        self.0 & 0x7f
    }

    pub fn into_inner(self) -> u8 {
        self.0
    }

    pub fn from_percent(percent: u8) -> Self {
        Self(percent + 128)
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SetHumidifierMode {
    pub mode: u8,
    pub param: u8,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct NotifyHumidifierMode {
    pub mode: u8,
    pub param: u8,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct HumidifierAutoMode {
    pub target_humidity: TargetHumidity,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SetSceneCode {
    code: u16,
    scence_param: String,
    scene_type: u32,
}

impl SetSceneCode {
    pub fn new(code: u16, scence_param: String, scene_type: u32) -> Self {
        Self {
            code,
            scence_param,
            scene_type,
        }
    }

    fn encode(&self) -> anyhow::Result<Vec<u8>> {
        match self.scene_type {
            // Static scenes have no parameter blob; only the activation
            // packet is sent.
            0 => self.encode_activation_only(),
            // RGBIC scenes (the H2800's `sceneType=6`) use a 17-byte
            // multi-packet stream. This is a different framing from the
            // legacy scene encoder below.
            6 => self.encode_rgbic(),
            _ => self.encode_legacy(),
        }
    }

    fn activation_frame(&self) -> anyhow::Result<Vec<u8>> {
        if self.code == 0 {
            anyhow::bail!("scene code 0 is not a valid activation");
        }
        let hi = (self.code >> 8) as u8;
        let lo = (self.code & 0xff) as u8;
        Ok(finish(vec![0x33, 0x05, 0x04, lo, hi]))
    }

    fn encode_activation_only(&self) -> anyhow::Result<Vec<u8>> {
        if !self.scence_param.is_empty() {
            anyhow::bail!("static scene {} has a parameter blob", self.code);
        }
        self.activation_frame()
    }

    /// Encode `sceneType=6` scenes, as used by the Govee H2800.
    ///
    /// The parameter blob is prefixed with `01 <packet count>` and split into
    /// 17-byte chunks. Every chunk becomes an `A3 <seq>` frame; the last frame
    /// uses `0xFF` as sequence number. Govee always sends at least two such
    /// frames, even for short parameters, followed by the activation frame.
    fn encode_rgbic(&self) -> anyhow::Result<Vec<u8>> {
        const PACKET_SIZE: usize = 17;
        const MAX_PACKETS: usize = 255;

        let bytes = data_encoding::BASE64.decode(self.scence_param.as_bytes())?;
        if bytes.first() != Some(&0x0a) {
            anyhow::bail!(
                "sceneType=6 parameter for scene {} must start with 0x0A",
                self.code
            );
        }

        let packets = std::cmp::max(2, (2 + bytes.len()).div_ceil(PACKET_SIZE));
        if packets > MAX_PACKETS {
            anyhow::bail!(
                "scene {} needs {packets} packets, max is {MAX_PACKETS}",
                self.code
            );
        }

        let mut stream = Vec::with_capacity(2 + bytes.len());
        stream.push(0x01);
        stream.push(packets as u8);
        stream.extend_from_slice(&bytes);

        let mut padded = Vec::with_capacity((packets + 1) * 20);
        for index in 0..packets {
            let sequence = if index + 1 == packets {
                0xff
            } else {
                index as u8
            };
            let start = index * PACKET_SIZE;
            let chunk = stream.get(start..).unwrap_or_default();
            let chunk = &chunk[..chunk.len().min(PACKET_SIZE)];

            let mut payload = Vec::with_capacity(2 + PACKET_SIZE);
            payload.push(0xa3);
            payload.push(sequence);
            payload.extend_from_slice(chunk);
            padded.append(&mut finish(payload));
        }

        padded.append(&mut self.activation_frame()?);
        Ok(padded)
    }

    /// For reference, see:
    /// <https://github.com/egold555/Govee-Reverse-Engineering/issues/11#issuecomment-2565692233>
    /// <https://github.com/AlgoClaw/Govee/blob/main/decoded/explanation>
    fn encode_legacy(&self) -> anyhow::Result<Vec<u8>> {
        let bytes = data_encoding::BASE64.decode(self.scence_param.as_bytes())?;

        let mut data = vec![0xa3, 0x00, 0x01, 0x00 /* line count */, 0x02];
        let mut num_lines = 0u8;
        let mut last_line_marker = 1;

        for b in bytes {
            if data.len().is_multiple_of(19) {
                num_lines += 1;

                data.push(0xa3);
                last_line_marker = data.len();

                data.push(num_lines);
            }

            data.push(b);
        }
        // The last line uses 0xff as the indicator, rather than its line number
        data[last_line_marker] = 0xff;
        // back-patch the number of lines into the packet
        data[3] = num_lines + 1;

        // Now apply padding and checksums
        let mut padded = vec![];
        for chunk in data.chunks(19) {
            let mut padded_chunk = chunk.to_vec();
            padded_chunk = finish(padded_chunk);
            padded.append(&mut padded_chunk);
        }

        // and finally encode the scene code as the final packet "line"
        padded.append(&mut self.activation_frame()?);
        Ok(padded)
    }

    fn decode(_data: &[u8]) -> anyhow::Result<GoveeBlePacket> {
        anyhow::bail!("SetSceneCode::decode is not implemented");
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SetDevicePower {
    pub on: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoveeBlePacket {
    Generic(HexBytes),
    #[allow(unused)] // can remove if/when SetSceneCode::decode has an impl
    SetSceneCode(SetSceneCode),
    SetDevicePower(SetDevicePower),
    SetHumidifierNightlight(SetHumidifierNightlightParams),
    NotifyHumidifierMode(NotifyHumidifierMode),
    SetHumidifierMode(SetHumidifierMode),
    NotifyHumidifierAutoMode(HumidifierAutoMode),
    NotifyHumidifierNightlight(NotifyHumidifierNightlightParams),
}

#[derive(Debug)]
pub struct Base64HexBytes(HexBytes);

impl Base64HexBytes {
    pub fn decode_for_sku(&self, sku: &str) -> GoveeBlePacket {
        MGR.decode_for_sku(sku, &self.0 .0)
    }

    pub fn encode_for_sku<T: 'static>(sku: &str, value: &T) -> anyhow::Result<Self> {
        MGR.encode_for_sku(sku, value)
            .map(|bytes| Base64HexBytes(HexBytes(bytes)))
    }

    pub fn base64(&self) -> Vec<String> {
        let mut result = vec![];
        for chunk in self.0 .0.chunks(20) {
            result.push(data_encoding::BASE64.encode(chunk));
        }
        result
    }

    pub fn with_bytes(bytes: Vec<u8>) -> Self {
        Self(HexBytes(finish(bytes)))
    }
}

impl<'de> Deserialize<'de> for Base64HexBytes {
    fn deserialize<D>(deserializer: D) -> Result<Self, <D as Deserializer<'de>>::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let encoded = String::deserialize(deserializer)?;
        let decoded = data_encoding::BASE64
            .decode(encoded.as_ref())
            .map_err(|e| D::Error::custom(format!("{e:#}")))?;
        Ok(Self(HexBytes(decoded)))
    }
}

fn calculate_checksum(data: &[u8]) -> u8 {
    let mut checksum: u8 = 0;
    for &b in data {
        checksum ^= b;
    }
    checksum
}

fn finish(mut data: Vec<u8>) -> Vec<u8> {
    let checksum = calculate_checksum(&data);
    data.resize(19, 0);
    data.push(checksum);
    data
}

/// The three independently switchable light zones of the Govee H2800.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    Desk,
    Ambient,
    Wall,
}

impl Zone {
    pub const ALL: [Zone; 3] = [Zone::Desk, Zone::Ambient, Zone::Wall];

    /// The Govee capability instance name for this zone.
    pub fn instance(self) -> &'static str {
        match self {
            Zone::Desk => "deskLightToggle",
            Zone::Ambient => "ambientLightToggle",
            Zone::Wall => "wallWashingLightToggle",
        }
    }

    /// Human-readable name used for the Home Assistant switch.
    pub fn label(self) -> &'static str {
        match self {
            Zone::Desk => "Desk light",
            Zone::Ambient => "Ambient light",
            Zone::Wall => "Wall-washing light",
        }
    }

    /// Zone byte in the H2800 `33 36 <zone> <on>` frame.
    pub fn code(self) -> u8 {
        match self {
            Zone::Desk => 0x02,
            Zone::Ambient => 0x00,
            Zone::Wall => 0x01,
        }
    }

    pub fn from_instance(instance: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|zone| zone.instance() == instance)
    }
}

/// Encode the 20-byte `ptReal` frame that switches one H2800 zone on or off.
pub fn encode_zone_toggle(zone: Zone, on: bool) -> Base64HexBytes {
    Base64HexBytes::with_bytes(vec![0x33, 0x36, zone.code(), u8::from(on)])
}

impl DecodePacketParam for bool {
    fn decode_param<'a>(&mut self, data: &'a [u8]) -> anyhow::Result<&'a [u8]> {
        let mut byte = 0u8;
        let remain = byte.decode_param(data)?;
        *self = itob(&byte);
        Ok(remain)
    }

    fn encode_param(&self, target: &mut Vec<u8>) {
        target.push(btoi(*self));
    }
}

fn btoi(on: bool) -> u8 {
    if on {
        1
    } else {
        0
    }
}

fn itob(i: &u8) -> bool {
    *i != 0
}

impl GoveeBlePacket {}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn packet_manager() {
        assert_eq!(
            MGR.decode_for_sku(
                "H7160",
                &[0x33, 0x05, 0x01, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 23]
            ),
            GoveeBlePacket::SetHumidifierMode(SetHumidifierMode {
                mode: 1,
                param: 0x20
            })
        );

        assert_eq!(
            MGR.encode_for_sku(
                "H7160",
                &SetHumidifierMode {
                    mode: 1,
                    param: 0x20
                }
            )
            .unwrap(),
            vec![0x33, 0x05, 0x01, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 23]
        );
    }

    fn round_trip<T: 'static + std::fmt::Debug>(sku: &str, value: &T, expect: GoveeBlePacket) {
        let bytes = Base64HexBytes::encode_for_sku(sku, value).unwrap();
        let decoded = bytes.decode_for_sku(sku);
        assert_eq!(decoded, expect);
    }

    #[test]
    fn basic_round_trip() {
        round_trip(
            "Generic:Light",
            &SetDevicePower { on: true },
            GoveeBlePacket::SetDevicePower(SetDevicePower { on: true }),
        );
        round_trip(
            "H7160",
            &SetHumidifierNightlightParams {
                on: true,
                r: 255,
                g: 69,
                b: 42,
                brightness: 100,
            },
            GoveeBlePacket::SetHumidifierNightlight(SetHumidifierNightlightParams {
                on: true,
                r: 255,
                g: 69,
                b: 42,
                brightness: 100,
            }),
        );
    }

    #[test]
    fn scene_command() {
        const FOREST_SCENCE_PARAM: &str = "AyYAAQAKAgH/GQG0CgoCyBQF//8AAP//////AP//lP8AFAGWAAAAACMAAg8FAgH/FAH7AAAB+goEBP8AtP8AR///4/8AAAAAAAAAABoAAAABAgH/BQHIFBQC7hQBAP8AAAAAAAAAAA==";
        const FOREST_SCENE_CODE: u16 = 212;

        let command = SetSceneCode::new(FOREST_SCENE_CODE, FOREST_SCENCE_PARAM.to_string(), 3);

        let padded = command.encode().unwrap();

        println!("data is:");
        let mut hex = String::new();
        for (idx, b) in padded.iter().enumerate() {
            if idx % 20 == 0 && !hex.is_empty() {
                hex.push('\n');
            } else if !hex.is_empty() {
                hex.push(' ');
            }
            hex.push_str(&format!("{b:02x}"));
        }
        println!("{hex}");

        k9::snapshot!(
            hex,
            "
a3 00 01 07 02 03 26 00 01 00 0a 02 01 ff 19 01 b4 0a 0a d9
a3 01 02 c8 14 05 ff ff 00 00 ff ff ff ff ff 00 ff ff 94 12
a3 02 ff 00 14 01 96 00 00 00 00 23 00 02 0f 05 02 01 ff 0a
a3 03 14 01 fb 00 00 01 fa 0a 04 04 ff 00 b4 ff 00 47 ff b3
a3 04 ff e3 ff 00 00 00 00 00 00 00 00 1a 00 00 00 01 02 5d
a3 05 01 ff 05 01 c8 14 14 02 ee 14 01 00 ff 00 00 00 00 92
a3 ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5c
33 05 04 d4 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 e6
"
        );
    }

    #[test]
    fn h2800_scene_vectors() {
        const CYBER_PARAM: &str = "CgIoAAAABAAB//8AxAEBAroUBAAA//8LFosA/wHo/xAA5gAA/AAAAgID/ygAAAAEAAH//wDEAQECuhQEAAD//wsWiwD/Aej/EADmAAD8AAACAAH/";
        const CYBER_CODE: u16 = 33285;

        let command = SetSceneCode::new(CYBER_CODE, CYBER_PARAM.to_string(), 6);
        let encoded = Base64HexBytes::encode_for_sku("Generic:Light", &command)
            .unwrap()
            .base64();

        let expected: Vec<String> = [
            "owABBgoCKAAAAAQAAf//AMQBAUU=",
            "owECuhQEAAD//wsWiwD/Aej/EGU=",
            "owIA5gAA/AAAAgID/ygAAAAEAGs=",
            "owMB//8AxAEBAroUBAAA//8LFtA=",
            "owSLAP8B6P8QAOYAAPwAAAIAAcw=",
            "o///AAAAAAAAAAAAAAAAAAAAAKM=",
            "MwUEBYIAAAAAAAAAAAAAAAAAALU=",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        assert_eq!(encoded, expected);
    }

    #[test]
    fn h2800_static_scene_is_activation_only() {
        let command = SetSceneCode::new(1, String::new(), 0);
        let bytes = command.encode().unwrap();
        assert_eq!(bytes.len(), 20);
        assert_eq!(&bytes[..5], &[0x33, 0x05, 0x04, 0x01, 0x00]);
        assert_eq!(bytes[19], 0x33);
    }

    #[test]
    fn h2800_short_param_uses_two_packets() {
        let param = [0x0a, 0x01, 0x02, 0x03];
        let command = SetSceneCode::new(402, data_encoding::BASE64.encode(&param), 6);
        let bytes = command.encode().unwrap();

        assert_eq!(bytes.len(), 60);
        assert_eq!(
            &bytes[..8],
            &[0xa3, 0x00, 0x01, 0x02, 0x0a, 0x01, 0x02, 0x03]
        );
        assert_eq!(&bytes[20..22], &[0xa3, 0xff]);
        assert!(bytes[22..39].iter().all(|&b| b == 0));
        assert_eq!(&bytes[40..45], &[0x33, 0x05, 0x04, 0x92, 0x01]);
    }

    #[test]
    fn h2800_packet_boundaries() {
        fn frame_count(param_len: usize) -> usize {
            let mut param = vec![0x0a];
            param.resize(param_len, 0);
            let command = SetSceneCode::new(402, data_encoding::BASE64.encode(&param), 6);
            command.encode().unwrap().len() / 20
        }

        assert_eq!(frame_count(15), 3); // full packet + empty 0xFF
        assert_eq!(frame_count(16), 3); // one byte in 0xFF
        assert_eq!(frame_count(32), 3); // two full A3 packets
        assert_eq!(frame_count(33), 4); // one byte in a third packet
    }

    #[test]
    fn h2800_scene_validation() {
        assert!(SetSceneCode::new(402, String::new(), 6).encode().is_err());
        assert!(
            SetSceneCode::new(402, data_encoding::BASE64.encode(&[0x0b]), 6)
                .encode()
                .is_err()
        );
        assert!(
            SetSceneCode::new(402, data_encoding::BASE64.encode(&[0x0a]), 0)
                .encode()
                .is_err()
        );
        assert!(SetSceneCode::new(0, String::new(), 0).encode().is_err());
    }

    #[test]
    fn h2800_zone_toggle_vectors() {
        let vectors = [
            (Zone::Ambient, true, "MzYAAQAAAAAAAAAAAAAAAAAAAAQ="),
            (Zone::Ambient, false, "MzYAAAAAAAAAAAAAAAAAAAAAAAU="),
            (Zone::Wall, true, "MzYBAQAAAAAAAAAAAAAAAAAAAAU="),
            (Zone::Wall, false, "MzYBAAAAAAAAAAAAAAAAAAAAAAQ="),
            (Zone::Desk, true, "MzYCAQAAAAAAAAAAAAAAAAAAAAY="),
            (Zone::Desk, false, "MzYCAAAAAAAAAAAAAAAAAAAAAAc="),
        ];

        for (zone, on, expected) in vectors {
            assert_eq!(
                encode_zone_toggle(zone, on).base64(),
                vec![expected],
                "unexpected frame for {zone:?} on={on}"
            );
        }
    }

    #[test]
    fn h2800_zone_instances() {
        assert_eq!(Zone::from_instance("deskLightToggle"), Some(Zone::Desk));
        assert_eq!(
            Zone::from_instance("ambientLightToggle"),
            Some(Zone::Ambient)
        );
        assert_eq!(
            Zone::from_instance("wallWashingLightToggle"),
            Some(Zone::Wall)
        );
        assert_eq!(Zone::from_instance("powerSwitch"), None);
        assert_eq!(Zone::from_instance(""), None);
    }
}
