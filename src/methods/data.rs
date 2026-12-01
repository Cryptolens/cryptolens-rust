use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::client::EmptyResponse;
use crate::models::{DataObjectOwner, DataObjectSelector, NewDataObject};
use crate::{Client, DataObject, Error, Result};

/// Data-object methods. Use the corresponding Data permission on the access token.
pub struct Data {
    client: Client,
    access_token: String,
}

#[derive(Clone, Copy, Serialize)]
#[serde(untagged, rename_all_fields = "PascalCase")]
enum Target<'a> {
    Key {
        product_id: u64,
        key: &'a str,
    },
    Owner {
        referencer_type: u8,
        referencer_id: u64,
    },
    ById {},
}

impl From<DataObjectOwner> for Target<'_> {
    fn from(owner: DataObjectOwner) -> Self {
        let (referencer_type, referencer_id) = match owner {
            DataObjectOwner::Account => (0, 0),
            DataObjectOwner::Product(id) => (1, id),
            DataObjectOwner::License(id) => (2, id),
        };
        Self::Owner {
            referencer_type,
            referencer_id,
        }
    }
}

#[derive(Serialize)]
struct DataRequest<'a, P> {
    #[serde(flatten)]
    target: Target<'a>,
    #[serde(flatten)]
    params: P,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "PascalCase")]
enum ChangeValue<'a> {
    Text {
        string_value: &'a str,
    },
    Integer {
        int_value: i32,
    },
    Counter {
        int_value: i32,
        enable_bound: bool,
        bound: Option<i32>,
    },
    Remove {},
}

#[derive(Serialize)]
struct Change<'a, 'b> {
    #[serde(flatten)]
    object: DataObjectSelector<'a>,
    #[serde(flatten)]
    value: ChangeValue<'b>,
}

impl Data {
    pub fn new(access_token: impl Into<String>) -> Self {
        Self::with_client(Client::new(), access_token)
    }

    pub fn with_client(client: Client, access_token: impl Into<String>) -> Self {
        Self {
            client,
            access_token: access_token.into(),
        }
    }

    /// Lists a license's current data objects, optionally filtering names by substring.
    pub async fn list_key_data_objects(
        &self,
        product_id: u64,
        key: &str,
        contains: Option<&str>,
    ) -> Result<Vec<DataObject>> {
        self.list(Target::Key { product_id, key }, contains).await
    }

    /// Creates an object on this license and returns its server-assigned ID.
    pub async fn add_data_object_to_key(
        &self,
        product_id: u64,
        key: &str,
        object: NewDataObject<'_>,
    ) -> Result<u64> {
        self.add(Target::Key { product_id, key }, object).await
    }

    /// Replaces the integer value of a named or numbered object on a license.
    pub async fn set_int_value_to_key<'a>(
        &self,
        product_id: u64,
        key: &str,
        object: impl Into<DataObjectSelector<'a>>,
        value: i32,
    ) -> Result<()> {
        self.change(
            "SetIntValue",
            Target::Key { product_id, key },
            object.into(),
            ChangeValue::Integer { int_value: value },
        )
        .await
    }

    /// Replaces the string value of a named or numbered object on a license.
    pub async fn set_string_value_to_key<'a>(
        &self,
        product_id: u64,
        key: &str,
        object: impl Into<DataObjectSelector<'a>>,
        value: &str,
    ) -> Result<()> {
        self.change(
            "SetStringValue",
            Target::Key { product_id, key },
            object.into(),
            ChangeValue::Text {
                string_value: value,
            },
        )
        .await
    }

    /// Removes an object from this license by ID or unique name.
    pub async fn remove_data_object_to_key<'a>(
        &self,
        product_id: u64,
        key: &str,
        object: impl Into<DataObjectSelector<'a>>,
    ) -> Result<()> {
        self.change(
            "RemoveDataObject",
            Target::Key { product_id, key },
            object.into(),
            ChangeValue::Remove {},
        )
        .await
    }

    /// Increments a counter when its current value is below the optional upper bound.
    pub async fn increment_int_value_to_key<'a>(
        &self,
        product_id: u64,
        key: &str,
        object: impl Into<DataObjectSelector<'a>>,
        amount: u32,
        upper_bound: Option<i32>,
    ) -> Result<()> {
        self.adjust(
            "IncrementIntValue",
            Target::Key { product_id, key },
            object.into(),
            amount,
            upper_bound,
        )
        .await
    }

    /// Decrements a counter when its current value is above the optional lower bound.
    pub async fn decrement_int_value_to_key<'a>(
        &self,
        product_id: u64,
        key: &str,
        object: impl Into<DataObjectSelector<'a>>,
        amount: u32,
        lower_bound: Option<i32>,
    ) -> Result<()> {
        self.adjust(
            "DecrementIntValue",
            Target::Key { product_id, key },
            object.into(),
            amount,
            lower_bound,
        )
        .await
    }

    /// Lists objects belonging to one account, product, or license.
    pub async fn list_data_objects(
        &self,
        owner: DataObjectOwner,
        contains: Option<&str>,
    ) -> Result<Vec<DataObject>> {
        self.list(owner.into(), contains).await
    }

    /// Creates an account-, product-, or license-level object using an administrative access token.
    pub async fn add_data_object(
        &self,
        owner: DataObjectOwner,
        object: NewDataObject<'_>,
    ) -> Result<u64> {
        self.add(owner.into(), object).await
    }

    /// Updates an object's integer by its globally unique data-object ID.
    pub async fn set_int_value(&self, id: u64, value: i32) -> Result<()> {
        self.change(
            "SetIntValue",
            Target::ById {},
            id.into(),
            ChangeValue::Integer { int_value: value },
        )
        .await
    }

    /// Updates an object's text by its globally unique data-object ID.
    pub async fn set_string_value(&self, id: u64, value: &str) -> Result<()> {
        self.change(
            "SetStringValue",
            Target::ById {},
            id.into(),
            ChangeValue::Text {
                string_value: value,
            },
        )
        .await
    }

    /// Removes the object with this globally unique data-object ID.
    pub async fn remove_data_object(&self, id: u64) -> Result<()> {
        self.change(
            "RemoveDataObject",
            Target::ById {},
            id.into(),
            ChangeValue::Remove {},
        )
        .await
    }

    async fn list(&self, target: Target<'_>, contains: Option<&str>) -> Result<Vec<DataObject>> {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Filter<'a> {
            contains: Option<&'a str>,
        }
        #[derive(Deserialize)]
        struct Listed {
            #[serde(rename = "dataObjects", alias = "DataObjects")]
            objects: Option<Vec<DataObject>>,
        }

        let response: Listed = self
            .request("ListDataObjects", target, Filter { contains })
            .await?;
        response
            .objects
            .ok_or_else(|| Error::Custom("ListDataObjects response is missing dataObjects".into()))
    }

    async fn add(&self, target: Target<'_>, object: NewDataObject<'_>) -> Result<u64> {
        #[derive(Deserialize)]
        struct Added {
            #[serde(alias = "Id")]
            id: Option<u64>,
        }
        let response: Added = self.request("AddDataObject", target, object).await?;
        response
            .id
            .ok_or_else(|| Error::Custom("AddDataObject response is missing id".into()))
    }

    async fn adjust(
        &self,
        method: &str,
        target: Target<'_>,
        object: DataObjectSelector<'_>,
        amount: u32,
        bound: Option<i32>,
    ) -> Result<()> {
        let int_value = i32::try_from(amount).map_err(|_| {
            Error::Custom("counter amount exceeds the API's 32-bit signed integer range".into())
        })?;
        let value = ChangeValue::Counter {
            int_value,
            enable_bound: bound.is_some(),
            bound,
        };
        self.change(method, target, object, value).await
    }

    async fn change(
        &self,
        method: &str,
        target: Target<'_>,
        object: DataObjectSelector<'_>,
        value: ChangeValue<'_>,
    ) -> Result<()> {
        let _: EmptyResponse = self
            .request(method, target, Change { object, value })
            .await?;
        Ok(())
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        target: Target<'_>,
        params: impl Serialize,
    ) -> Result<T> {
        let suffix = match target {
            Target::Key { .. } => "ToKey",
            _ => "",
        };
        let route = format!("data/{method}{suffix}");
        self.client
            .post(&route, &self.access_token, &DataRequest { target, params })
            .await
    }
}
