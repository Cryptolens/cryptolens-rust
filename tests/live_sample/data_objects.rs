use super::{Sample, TestResult, http_builder};
use cryptolens::{
    DataObject, Error, Result as SdkResult,
    methods::{Data, DataObjectOwner, NewDataObject},
};
use uuid::Uuid;

fn check_value(objects: &[DataObject], name: &str, id: u64, number: i32, text: &str) -> TestResult {
    let mut matches = objects.iter().filter(|object| object.name == name);
    let object = matches
        .next()
        .ok_or_else(|| format!("Missing test object {name}"))?;
    if matches.next().is_some() || object.id != id {
        return Err(format!("Unexpected ID or duplicate name for test object {name}").into());
    }
    if object.int_value != number || object.string_value != text {
        return Err(format!("Read-back for {name} did not return {number} and {text:?}").into());
    }
    Ok(())
}

fn expect_bound_rejection(result: SdkResult<()>) -> TestResult {
    match result {
        Err(Error::Api(message)) if message.to_ascii_lowercase().contains("bound") => Ok(()),
        Err(other) => Err(other.into()),
        Ok(()) => Err("The API accepted a counter update at its bound".into()),
    }
}

// The unique name also lets us recover the object if the add response was lost.
async fn finish_and_remove_object(
    name: &str,
    verified_id: Option<u64>,
    checks: TestResult,
    list: impl AsyncFn() -> SdkResult<Vec<DataObject>>,
    remove: impl AsyncFn(u64) -> SdkResult<()>,
) -> TestResult {
    let cleanup: TestResult = async {
        let id = if let Some(id) = verified_id {
            id
        } else {
            let objects = list().await?;
            let mut matches = objects.iter().filter(|object| object.name == name);
            let Some(object) = matches.next() else {
                return Ok(());
            };
            if matches.next().is_some() {
                return Err("Multiple objects matched the generated test name".into());
            }
            object.id
        };
        remove(id).await?;
        if list()
            .await?
            .iter()
            .any(|object| object.id == id || object.name == name)
        {
            return Err("The temporary object is still present after removal".into());
        }
        Ok(())
    }
    .await;
    if let Err(error) = cleanup {
        let detail = checks
            .err()
            .map(|e| format!(" Earlier check: {e}."))
            .unwrap_or_default();
        return Err(format!("Cleanup for {name} failed: {error}.{detail}").into());
    }
    checks
}

#[tokio::test]
#[ignore = "creates, changes, and removes a temporary object on the sample license"]
async fn key_values_and_counter_bounds() -> TestResult {
    let sample = Sample::load()?;
    let data = Data::with_client(http_builder().try_into()?, sample.token);
    let product = sample.product_id;
    let key = sample.key.as_str();
    let name = format!("rust-sdk-key-{}", Uuid::new_v4().simple());
    let list = async || data.list_key_data_objects(product, key, Some(&name)).await;
    let object = NewDataObject {
        name: &name,
        int_value: 1,
        string_value: "created",
        check_for_duplicates: true,
    };
    let created = data.add_data_object_to_key(product, key, object).await;
    if let Err(error @ Error::Api(_)) = created {
        return Err(error.into());
    }
    let mut verified_id = None;
    let checks = async {
        let id = created?;
        let check = async |number, text: &str| check_value(&list().await?, &name, id, number, text);
        check(1, "created").await?;
        verified_id = Some(id);
        data.set_int_value_to_key(product, key, id, 2).await?;
        check(2, "created").await?;
        data.set_string_value_to_key(product, key, name.as_str(), "updated & verified")
            .await?;
        check(2, "updated & verified").await?;

        data.increment_int_value_to_key(product, key, id, 1, Some(3))
            .await?;
        check(3, "updated & verified").await?;
        expect_bound_rejection(
            data.increment_int_value_to_key(product, key, id, 1, Some(3))
                .await,
        )?;
        check(3, "updated & verified").await?;

        data.decrement_int_value_to_key(product, key, name.as_str(), 1, Some(2))
            .await?;
        check(2, "updated & verified").await?;
        expect_bound_rejection(
            data.decrement_int_value_to_key(product, key, id, 1, Some(2))
                .await,
        )?;
        check(2, "updated & verified").await
    }
    .await;
    finish_and_remove_object(&name, verified_id, checks, list, async |id| {
        data.remove_data_object_to_key(product, key, id).await
    })
    .await
}

#[tokio::test]
#[ignore = "tests general data-object methods on a temporary object owned by the sample license"]
async fn general_methods_on_sample_license() -> TestResult {
    let sample = Sample::load()?;
    let (keys, _) = sample.key_client()?;
    let license = keys.get_key(sample.product_id, &sample.key).await?;
    let owner = DataObjectOwner::License(
        license
            .global_id
            .ok_or("GetKey must expose the global license ID")?,
    );
    let data = Data::with_client(http_builder().try_into()?, sample.token);
    let name = format!("rust-sdk-owner-{}", Uuid::new_v4().simple());
    let list = async || data.list_data_objects(owner, Some(&name)).await;
    let object = NewDataObject {
        name: &name,
        int_value: 1,
        string_value: "created",
        check_for_duplicates: true,
    };
    let created = data.add_data_object(owner, object).await;
    if let Err(error @ Error::Api(_)) = created {
        return Err(error.into());
    }
    let mut verified_id = None;
    let checks = async {
        let id = created?;
        check_value(&list().await?, &name, id, 1, "created")?;
        verified_id = Some(id);
        data.set_int_value(id, -3).await?;
        check_value(&list().await?, &name, id, -3, "created")?;
        data.set_string_value(id, "updated & verified").await?;
        check_value(&list().await?, &name, id, -3, "updated & verified")?;

        let by_key = data
            .list_key_data_objects(sample.product_id, &sample.key, Some(&name))
            .await?;
        check_value(&by_key, &name, id, -3, "updated & verified")
    }
    .await;
    finish_and_remove_object(&name, verified_id, checks, list, async |id| {
        data.remove_data_object(id).await
    })
    .await
}
