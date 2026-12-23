//! AOSP `aapt.pb` messages used by Android App Bundles.
//!
//! Field numbers follow `frameworks/base/tools/aapt2/Resources.proto` and
//! `Configuration.proto`. Structs are derived with `prost::Message` so
//! `cargo build` / `cargo test` do not require `protoc`.

#![allow(clippy::doc_markdown)]

/// Source string pool stored in a `ResourceTable` (not emitted into ARSC).
#[derive(Clone, PartialEq, prost::Message)]
pub struct StringPool {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

/// Line/column of a declared entity.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct SourcePosition {
    #[prost(uint32, tag = "1")]
    pub line_number: u32,
    #[prost(uint32, tag = "2")]
    pub column_number: u32,
}

/// Source file information for a resource table entity.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Source {
    #[prost(uint32, tag = "1")]
    pub path_idx: u32,
    #[prost(message, optional, tag = "2")]
    pub position: Option<SourcePosition>,
}

/// Build tool fingerprint.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ToolFingerprint {
    #[prost(string, tag = "1")]
    pub tool: String,
    #[prost(string, tag = "2")]
    pub version: String,
}

/// Dynamic package reference.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DynamicRefTable {
    #[prost(message, optional, tag = "1")]
    pub package_id: Option<PackageId>,
    #[prost(string, tag = "2")]
    pub package_name: String,
}

/// Top-level AAB resource table (`base/resources.pb`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ResourceTable {
    #[prost(message, optional, tag = "1")]
    pub source_pool: Option<StringPool>,
    #[prost(message, repeated, tag = "2")]
    pub package: Vec<Package>,
    #[prost(message, repeated, tag = "3")]
    pub overlayable: Vec<Overlayable>,
    #[prost(message, repeated, tag = "4")]
    pub tool_fingerprint: Vec<ToolFingerprint>,
    #[prost(message, repeated, tag = "5")]
    pub dynamic_ref_table: Vec<DynamicRefTable>,
}

/// Package ID in `[0x00, 0xff]`.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct PackageId {
    #[prost(uint32, tag = "1")]
    pub id: u32,
}

/// Resources belonging to one Android package.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Package {
    #[prost(message, optional, tag = "1")]
    pub package_id: Option<PackageId>,
    #[prost(string, tag = "2")]
    pub package_name: String,
    #[prost(message, repeated, tag = "3")]
    pub r#type: Vec<Type>,
}

/// Type ID in `[0x01, 0xff]`.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct TypeId {
    #[prost(uint32, tag = "1")]
    pub id: u32,
}

/// Resource type (`drawable`, `string`, …).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Type {
    #[prost(message, optional, tag = "1")]
    pub type_id: Option<TypeId>,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(message, repeated, tag = "3")]
    pub entry: Vec<Entry>,
}

/// Visibility of a resource entry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Visibility {
    #[prost(enumeration = "visibility::Level", tag = "1")]
    pub level: i32,
    #[prost(message, optional, tag = "2")]
    pub source: Option<Source>,
    #[prost(string, tag = "3")]
    pub comment: String,
    #[prost(bool, tag = "4")]
    pub staged_api: bool,
}

/// Nested visibility definitions.
pub mod visibility {
    /// Visibility level.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Level {
        Unknown = 0,
        Private = 1,
        Public = 2,
    }
}

/// Overlay allow-new marker.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AllowNew {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Source>,
    #[prost(string, tag = "2")]
    pub comment: String,
}

/// Overlayable declaration.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Overlayable {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(message, optional, tag = "2")]
    pub source: Option<Source>,
    #[prost(string, tag = "3")]
    pub actor: String,
}

/// Overlayable item attached to an entry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct OverlayableItem {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Source>,
    #[prost(string, tag = "2")]
    pub comment: String,
    #[prost(enumeration = "overlayable_item::Policy", repeated, tag = "3")]
    pub policy: Vec<i32>,
    #[prost(uint32, tag = "4")]
    pub overlayable_idx: u32,
}

/// Nested overlayable policy values.
pub mod overlayable_item {
    /// Overlay policy.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Policy {
        None = 0,
        Public = 1,
        System = 2,
        Vendor = 3,
        Product = 4,
        Signature = 5,
        Odm = 6,
        Oem = 7,
        Actor = 8,
        ConfigSignature = 9,
    }
}

/// Staged resource ID.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StagedId {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Source>,
    #[prost(uint32, tag = "2")]
    pub staged_id: u32,
}

/// Entry ID in `[0x0000, 0xffff]`.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct EntryId {
    #[prost(uint32, tag = "1")]
    pub id: u32,
}

/// Named resource entry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Entry {
    #[prost(message, optional, tag = "1")]
    pub entry_id: Option<EntryId>,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(message, optional, tag = "3")]
    pub visibility: Option<Visibility>,
    #[prost(message, optional, tag = "4")]
    pub allow_new: Option<AllowNew>,
    #[prost(message, optional, tag = "5")]
    pub overlayable_item: Option<OverlayableItem>,
    #[prost(message, repeated, tag = "6")]
    pub config_value: Vec<ConfigValue>,
    #[prost(message, optional, tag = "7")]
    pub staged_id: Option<StagedId>,
    #[prost(message, repeated, tag = "8")]
    pub flag_disabled_config_value: Vec<ConfigValue>,
}

/// Configuration/value pair.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ConfigValue {
    #[prost(message, optional, tag = "1")]
    pub config: Option<Configuration>,
    #[prost(message, optional, tag = "2")]
    pub value: Option<Value>,
}

/// Device configuration axes.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Configuration {
    #[prost(uint32, tag = "1")]
    pub mcc: u32,
    #[prost(uint32, tag = "2")]
    pub mnc: u32,
    #[prost(string, tag = "3")]
    pub locale: String,
    #[prost(enumeration = "configuration::LayoutDirection", tag = "4")]
    pub layout_direction: i32,
    #[prost(uint32, tag = "5")]
    pub screen_width: u32,
    #[prost(uint32, tag = "6")]
    pub screen_height: u32,
    #[prost(uint32, tag = "7")]
    pub screen_width_dp: u32,
    #[prost(uint32, tag = "8")]
    pub screen_height_dp: u32,
    #[prost(uint32, tag = "9")]
    pub smallest_screen_width_dp: u32,
    #[prost(enumeration = "configuration::ScreenLayoutSize", tag = "10")]
    pub screen_layout_size: i32,
    #[prost(enumeration = "configuration::ScreenLayoutLong", tag = "11")]
    pub screen_layout_long: i32,
    #[prost(enumeration = "configuration::ScreenRound", tag = "12")]
    pub screen_round: i32,
    #[prost(enumeration = "configuration::WideColorGamut", tag = "13")]
    pub wide_color_gamut: i32,
    #[prost(enumeration = "configuration::Hdr", tag = "14")]
    pub hdr: i32,
    #[prost(enumeration = "configuration::Orientation", tag = "15")]
    pub orientation: i32,
    #[prost(enumeration = "configuration::UiModeType", tag = "16")]
    pub ui_mode_type: i32,
    #[prost(enumeration = "configuration::UiModeNight", tag = "17")]
    pub ui_mode_night: i32,
    #[prost(uint32, tag = "18")]
    pub density: u32,
    #[prost(enumeration = "configuration::Touchscreen", tag = "19")]
    pub touchscreen: i32,
    #[prost(enumeration = "configuration::KeysHidden", tag = "20")]
    pub keys_hidden: i32,
    #[prost(enumeration = "configuration::Keyboard", tag = "21")]
    pub keyboard: i32,
    #[prost(enumeration = "configuration::NavHidden", tag = "22")]
    pub nav_hidden: i32,
    #[prost(enumeration = "configuration::Navigation", tag = "23")]
    pub navigation: i32,
    #[prost(uint32, tag = "24")]
    pub sdk_version: u32,
    #[prost(string, tag = "25")]
    pub product: String,
    #[prost(enumeration = "configuration::GrammaticalGender", tag = "26")]
    pub grammatical_gender: i32,
}

/// Nested configuration enumerations.
pub mod configuration {
    /// Layout direction.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum LayoutDirection {
        Unset = 0,
        Ltr = 1,
        Rtl = 2,
    }
    /// Screen layout size.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum ScreenLayoutSize {
        Unset = 0,
        Small = 1,
        Normal = 2,
        Large = 3,
        Xlarge = 4,
    }
    /// Screen layout long.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum ScreenLayoutLong {
        Unset = 0,
        Long = 1,
        Notlong = 2,
    }
    /// Round screen.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum ScreenRound {
        Unset = 0,
        Round = 1,
        Notround = 2,
    }
    /// Wide color gamut.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum WideColorGamut {
        Unset = 0,
        Widecg = 1,
        Nowidecg = 2,
    }
    /// HDR.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Hdr {
        Unset = 0,
        Highdr = 1,
        Lowdr = 2,
    }
    /// Orientation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Orientation {
        Unset = 0,
        Port = 1,
        Land = 2,
        Square = 3,
    }
    /// UI mode type.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum UiModeType {
        Unset = 0,
        Normal = 1,
        Desk = 2,
        Car = 3,
        Television = 4,
        Appliance = 5,
        Watch = 6,
        Vrheadset = 7,
    }
    /// Night mode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum UiModeNight {
        Unset = 0,
        Night = 1,
        Notnight = 2,
    }
    /// Touchscreen.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Touchscreen {
        Unset = 0,
        Notouch = 1,
        Stylus = 2,
        Finger = 3,
    }
    /// Keys hidden.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum KeysHidden {
        Unset = 0,
        Keysexposed = 1,
        Keyshidden = 2,
        Keyssoft = 3,
    }
    /// Keyboard.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Keyboard {
        Unset = 0,
        Nokeys = 1,
        Qwerty = 2,
        Twelvekey = 3,
    }
    /// Navigation hidden.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum NavHidden {
        Unset = 0,
        Navexposed = 1,
        Navhidden = 2,
    }
    /// Navigation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Navigation {
        Unset = 0,
        Nonav = 1,
        Dpad = 2,
        Trackball = 3,
        Wheel = 4,
    }
    /// Grammatical gender.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum GrammaticalGender {
        Uset = 0,
        Neuter = 1,
        Feminine = 2,
        Masculine = 3,
    }
}

/// Resource value metadata plus item or compound payload.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Value {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Source>,
    #[prost(string, tag = "2")]
    pub comment: String,
    #[prost(bool, tag = "3")]
    pub weak: bool,
    #[prost(oneof = "value::Value", tags = "4, 5")]
    pub value: Option<value::Value>,
}

/// Nested value oneof.
pub mod value {
    /// Item or compound value.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "4")]
        Item(super::Item),
        #[prost(message, tag = "5")]
        CompoundValue(super::CompoundValue),
    }
}

/// Inline resource item.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Item {
    #[prost(oneof = "item::Value", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub value: Option<item::Value>,
    #[prost(uint32, tag = "8")]
    pub flag_status: u32,
    #[prost(bool, tag = "9")]
    pub flag_negated: bool,
    #[prost(string, tag = "10")]
    pub flag_name: String,
}

/// Nested item oneof.
pub mod item {
    /// Concrete item payload.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "1")]
        Ref(super::Reference),
        #[prost(message, tag = "2")]
        Str(super::StringValue),
        #[prost(message, tag = "3")]
        RawStr(super::RawString),
        #[prost(message, tag = "4")]
        StyledStr(super::StyledString),
        #[prost(message, tag = "5")]
        File(super::FileReference),
        #[prost(message, tag = "6")]
        Id(super::Id),
        #[prost(message, tag = "7")]
        Prim(super::Primitive),
    }
}

/// Compound resource value.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CompoundValue {
    #[prost(oneof = "compound_value::Value", tags = "1, 2, 3, 4, 5, 6")]
    pub value: Option<compound_value::Value>,
    #[prost(uint32, tag = "7")]
    pub flag_status: u32,
    #[prost(bool, tag = "8")]
    pub flag_negated: bool,
    #[prost(string, tag = "9")]
    pub flag_name: String,
}

/// Nested compound oneof.
pub mod compound_value {
    /// Concrete compound payload.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "1")]
        Attr(super::Attribute),
        #[prost(message, tag = "2")]
        Style(super::Style),
        #[prost(message, tag = "3")]
        Styleable(super::Styleable),
        #[prost(message, tag = "4")]
        Array(super::Array),
        #[prost(message, tag = "5")]
        Plural(super::Plural),
        #[prost(message, tag = "6")]
        Macro(super::MacroBody),
    }
}

/// Optional boolean wrapper.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct Boolean {
    #[prost(bool, tag = "1")]
    pub value: bool,
}

/// Resource reference.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Reference {
    #[prost(enumeration = "reference::Type", tag = "1")]
    pub r#type: i32,
    #[prost(uint32, tag = "2")]
    pub id: u32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(bool, tag = "4")]
    pub private: bool,
    #[prost(message, optional, tag = "5")]
    pub is_dynamic: Option<Boolean>,
    #[prost(uint32, tag = "6")]
    pub type_flags: u32,
    #[prost(bool, tag = "7")]
    pub allow_raw: bool,
}

/// Nested reference type.
pub mod reference {
    /// Reference kind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Type {
        Reference = 0,
        Attribute = 1,
    }
}

/// Placeholder ID value.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct Id {}

/// String item. Named `StringValue` to avoid clashing with `String`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StringValue {
    #[prost(string, tag = "1")]
    pub value: String,
}

/// Raw string item.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RawString {
    #[prost(string, tag = "1")]
    pub value: String,
}

/// Styled string item.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StyledString {
    #[prost(string, tag = "1")]
    pub value: String,
    #[prost(message, repeated, tag = "2")]
    pub span: Vec<styled_string::Span>,
}

/// Nested styled string span.
pub mod styled_string {
    /// Style span.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Span {
        #[prost(string, tag = "1")]
        pub tag: String,
        #[prost(uint32, tag = "2")]
        pub first_char: u32,
        #[prost(uint32, tag = "3")]
        pub last_char: u32,
    }
}

/// File-backed resource (`res/...`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct FileReference {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(enumeration = "file_reference::Type", tag = "2")]
    pub r#type: i32,
}

/// Nested file reference type.
pub mod file_reference {
    /// File kind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Type {
        Unknown = 0,
        Png = 1,
        BinaryXml = 2,
        ProtoXml = 3,
    }
}

/// Primitive resource value.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct Primitive {
    #[prost(
        oneof = "primitive::OneofValue",
        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14"
    )]
    pub oneof_value: Option<primitive::OneofValue>,
}

/// Nested primitive oneof.
pub mod primitive {
    /// Null primitive.
    #[derive(Clone, Copy, PartialEq, prost::Message)]
    pub struct NullType {}
    /// Empty primitive.
    #[derive(Clone, Copy, PartialEq, prost::Message)]
    pub struct EmptyType {}
    /// Concrete primitive payload.
    #[derive(Clone, Copy, PartialEq, prost::Oneof)]
    pub enum OneofValue {
        #[prost(message, tag = "1")]
        NullValue(NullType),
        #[prost(message, tag = "2")]
        EmptyValue(EmptyType),
        #[prost(float, tag = "3")]
        FloatValue(f32),
        #[prost(float, tag = "4")]
        DimensionValueDeprecated(f32),
        #[prost(float, tag = "5")]
        FractionValueDeprecated(f32),
        #[prost(int32, tag = "6")]
        IntDecimalValue(i32),
        #[prost(uint32, tag = "7")]
        IntHexadecimalValue(u32),
        #[prost(bool, tag = "8")]
        BooleanValue(bool),
        #[prost(uint32, tag = "9")]
        ColorArgb8Value(u32),
        #[prost(uint32, tag = "10")]
        ColorRgb8Value(u32),
        #[prost(uint32, tag = "11")]
        ColorArgb4Value(u32),
        #[prost(uint32, tag = "12")]
        ColorRgb4Value(u32),
        #[prost(uint32, tag = "13")]
        DimensionValue(u32),
        #[prost(uint32, tag = "14")]
        FractionValue(u32),
    }
}

/// Attribute definition.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Attribute {
    #[prost(uint32, tag = "1")]
    pub format_flags: u32,
    #[prost(int32, tag = "2")]
    pub min_int: i32,
    #[prost(int32, tag = "3")]
    pub max_int: i32,
    #[prost(message, repeated, tag = "4")]
    pub symbol: Vec<attribute::Symbol>,
}

/// Nested attribute types.
pub mod attribute {
    /// Enum/flag symbol.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Symbol {
        #[prost(message, optional, tag = "1")]
        pub source: Option<super::Source>,
        #[prost(string, tag = "2")]
        pub comment: String,
        #[prost(message, optional, tag = "3")]
        pub name: Option<super::Reference>,
        #[prost(uint32, tag = "4")]
        pub value: u32,
        #[prost(uint32, tag = "5")]
        pub r#type: u32,
    }
}

/// Style compound value.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Style {
    #[prost(message, optional, tag = "1")]
    pub parent: Option<Reference>,
    #[prost(message, optional, tag = "2")]
    pub parent_source: Option<Source>,
    #[prost(message, repeated, tag = "3")]
    pub entry: Vec<style::Entry>,
}

/// Nested style entry.
pub mod style {
    /// Style attribute/value pair.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Entry {
        #[prost(message, optional, tag = "1")]
        pub source: Option<super::Source>,
        #[prost(string, tag = "2")]
        pub comment: String,
        #[prost(message, optional, tag = "3")]
        pub key: Option<super::Reference>,
        #[prost(message, optional, tag = "4")]
        pub item: Option<super::Item>,
    }
}

/// Styleable compound value.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Styleable {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<styleable::Entry>,
}

/// Nested styleable entry.
pub mod styleable {
    /// Styleable attribute.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Entry {
        #[prost(message, optional, tag = "1")]
        pub source: Option<super::Source>,
        #[prost(string, tag = "2")]
        pub comment: String,
        #[prost(message, optional, tag = "3")]
        pub attr: Option<super::Reference>,
    }
}

/// Array compound value.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Array {
    #[prost(message, repeated, tag = "1")]
    pub element: Vec<array::Element>,
}

/// Nested array element.
pub mod array {
    /// Array element.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Element {
        #[prost(message, optional, tag = "1")]
        pub source: Option<super::Source>,
        #[prost(string, tag = "2")]
        pub comment: String,
        #[prost(message, optional, tag = "3")]
        pub item: Option<super::Item>,
    }
}

/// Plural compound value.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Plural {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<plural::Entry>,
}

/// Nested plural types.
pub mod plural {
    /// Plural arity.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum Arity {
        Zero = 0,
        One = 1,
        Two = 2,
        Few = 3,
        Many = 4,
        Other = 5,
    }
    /// Plural entry.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Entry {
        #[prost(message, optional, tag = "1")]
        pub source: Option<super::Source>,
        #[prost(string, tag = "2")]
        pub comment: String,
        #[prost(enumeration = "Arity", tag = "3")]
        pub arity: i32,
        #[prost(message, optional, tag = "4")]
        pub item: Option<super::Item>,
    }
}

/// Macro body.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MacroBody {
    #[prost(string, tag = "1")]
    pub raw_string: String,
    #[prost(message, optional, tag = "2")]
    pub style_string: Option<StyleString>,
    #[prost(message, repeated, tag = "3")]
    pub untranslatable_sections: Vec<UntranslatableSection>,
    #[prost(message, repeated, tag = "4")]
    pub namespace_stack: Vec<NamespaceAlias>,
    #[prost(message, optional, tag = "5")]
    pub source: Option<SourcePosition>,
}

/// Namespace alias used by macros.
#[derive(Clone, PartialEq, prost::Message)]
pub struct NamespaceAlias {
    #[prost(string, tag = "1")]
    pub prefix: String,
    #[prost(string, tag = "2")]
    pub package_name: String,
    #[prost(bool, tag = "3")]
    pub is_private: bool,
}

/// Styled macro string.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StyleString {
    #[prost(string, tag = "1")]
    pub str: String,
    #[prost(message, repeated, tag = "2")]
    pub spans: Vec<style_string::Span>,
}

/// Nested style string span.
pub mod style_string {
    /// Macro style span.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Span {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(uint32, tag = "2")]
        pub start_index: u32,
        #[prost(uint32, tag = "3")]
        pub end_index: u32,
    }
}

/// Untranslatable slice of a macro.
#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct UntranslatableSection {
    #[prost(uint64, tag = "1")]
    pub start_index: u64,
    #[prost(uint64, tag = "2")]
    pub end_index: u64,
}

/// Compiled proto XML node (`AndroidManifest.xml` inside an AAB).
#[derive(Clone, PartialEq, prost::Message)]
pub struct XmlNode {
    #[prost(oneof = "xml_node::Node", tags = "1, 2")]
    pub node: Option<xml_node::Node>,
    #[prost(message, optional, tag = "3")]
    pub source: Option<SourcePosition>,
}

/// Nested XML node oneof.
pub mod xml_node {
    /// Element or text.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Node {
        #[prost(message, tag = "1")]
        Element(super::XmlElement),
        #[prost(string, tag = "2")]
        Text(String),
    }
}

/// XML element.
#[derive(Clone, PartialEq, prost::Message)]
pub struct XmlElement {
    #[prost(message, repeated, tag = "1")]
    pub namespace_declaration: Vec<XmlNamespace>,
    #[prost(string, tag = "2")]
    pub namespace_uri: String,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(message, repeated, tag = "4")]
    pub attribute: Vec<XmlAttribute>,
    #[prost(message, repeated, tag = "5")]
    pub child: Vec<XmlNode>,
}

/// XML namespace declaration.
#[derive(Clone, PartialEq, prost::Message)]
pub struct XmlNamespace {
    #[prost(string, tag = "1")]
    pub prefix: String,
    #[prost(string, tag = "2")]
    pub uri: String,
    #[prost(message, optional, tag = "3")]
    pub source: Option<SourcePosition>,
}

/// XML attribute.
#[derive(Clone, PartialEq, prost::Message)]
pub struct XmlAttribute {
    #[prost(string, tag = "1")]
    pub namespace_uri: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub value: String,
    #[prost(message, optional, tag = "4")]
    pub source: Option<SourcePosition>,
    #[prost(uint32, tag = "5")]
    pub resource_id: u32,
    #[prost(message, optional, tag = "6")]
    pub compiled_item: Option<Item>,
}

/// Decode a `ResourceTable` from protobuf bytes.
pub fn decode_resource_table(bytes: &[u8]) -> crate::error::Result<ResourceTable> {
    Ok(prost::Message::decode(bytes)?)
}

/// Encode a `ResourceTable` to protobuf bytes.
pub fn encode_resource_table(table: &ResourceTable) -> crate::error::Result<Vec<u8>> {
    let mut buf = Vec::new();
    prost::Message::encode(table, &mut buf)?;
    Ok(buf)
}

/// Decode a proto `XmlNode` (AAB manifest or compiled XML).
pub fn decode_xml_node(bytes: &[u8]) -> crate::error::Result<XmlNode> {
    Ok(prost::Message::decode(bytes)?)
}

/// Encode a proto `XmlNode`.
pub fn encode_xml_node(node: &XmlNode) -> crate::error::Result<Vec<u8>> {
    let mut buf = Vec::new();
    prost::Message::encode(node, &mut buf)?;
    Ok(buf)
}
