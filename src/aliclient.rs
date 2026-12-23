use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use core::str;
use hmac::{Hmac, Mac};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use reqwest::{
    Client, Method, Response, StatusCode,
    header::{HeaderMap, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use std::time::{SystemTime, SystemTimeError};

// 生成 x-acs-date
pub fn current_timestamp() -> Result<u64, SystemTimeError> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs())
}
// URL编码处理
pub fn percent_code(encode_str: &str) -> Cow<'_, str> {
    let encoded = utf8_percent_encode(encode_str, NON_ALPHANUMERIC)
        .to_string()
        .replace("+", "20%")
        .replace("%5F", "_")
        .replace("%2D", "-")
        .replace("%2E", ".")
        .replace("%7E", "~");

    Cow::Owned(encoded) // 返回一个 Cow<str> 可以持有 String 或 &str
}

/// 计算SHA256哈希
pub fn sha256_hex(message: &str) -> String {
    use hex;
    let mut hasher = Sha256::new();
    hasher.update(message);
    hex::encode(hasher.finalize())
    // format!("{:x}", hasher.finalize()).to_lowercase()
}
// HMAC SHA256
pub fn hmac256(key: &[u8], message: &str) -> Result<Vec<u8>, String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| format!("use data key on sha256 fail:{}", e))?;
    mac.update(message.as_bytes());
    let signature = mac.finalize();
    Ok(signature.into_bytes().to_vec())
}
// 生成签名唯一随机数
pub fn generate_random_string(length: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rng = rand::rng();
    (0..length)
        .map(|_| CHARSET[rng.random_range(0..CHARSET.len())] as char)
        .collect()
}
pub fn generate_nonce() -> String {
    generate_random_string(32)
}
// 构建规范化查询参数（编码后）
pub fn build_sored_encoded_query_string(query_params: &[(&str, &str)]) -> String {
    let sorted_query_params: BTreeMap<_, _> = query_params.iter().copied().collect();
    let encoded_params: Vec<String> = sorted_query_params
        .into_iter()
        .map(|(k, v)| {
            let encoded_key = percent_code(k);
            let encoded_value = percent_code(v);
            format!("{}={}", encoded_key, encoded_value)
        })
        .collect();
    encoded_params.join("&")
}
// 读取响应
pub async fn read_response(result: Response) -> Result<(StatusCode, String), String> {
    let status = result.status();
    let data = result
        .bytes()
        .await
        .map_err(|e| format!("Read response body failed: {}", e))?;
    let res = match str::from_utf8(&data) {
        Ok(s) => s.to_string(),
        Err(_) => return Err("Body contains non UTF-8 characters".to_string()),
    };
    Ok((status, res))
}
// 定义 FormData 类型数据的value类型
#[derive(Debug, Clone)]
#[allow(unused)]
pub enum FormValue {
    String(String),
    Vec(Vec<String>),
    HashMap(HashMap<String, String>),
}

#[allow(unused)]
pub enum RequestBody {
    Json(HashMap<String, Value>),         // Json
    Binary(Vec<u8>),                      // Binary
    FormData(HashMap<String, FormValue>), //  FormData
    None,
}
// 规范化请求
#[allow(clippy::too_many_arguments)]
pub async fn call_api(
    client: Client,
    method: Method,
    host: &str,
    canonical_uri: &str,
    query_params: &[(&str, &str)],
    action: &str,
    version: &str,
    body: RequestBody,
    access_key_id: &str,
    access_key_secret: &str,
) -> Result<String, String> {
    // 根据 body 类型处理请求体内容,将处理后的存储在 body_content 变量中。
    let body_content = match &body {
        RequestBody::Json(body_map) => json!(body_map).to_string(),
        RequestBody::Binary(binary_data) => STANDARD.encode(binary_data),
        RequestBody::FormData(form_data) => {
            let params: Vec<String> = form_data
                .iter()
                .flat_map(|(k, v)| match v {
                    FormValue::String(s) => {
                        vec![format!("{}={}", percent_code(k), percent_code(s))]
                    }
                    FormValue::Vec(vec) => vec
                        .iter()
                        .map(|s| format!("{}={}", percent_code(k), percent_code(s)))
                        .collect::<Vec<_>>(),
                    FormValue::HashMap(map) => map
                        .iter()
                        .map(|(sk, sv)| format!("{}={}", percent_code(sk), percent_code(sv)))
                        .collect::<Vec<_>>(),
                })
                .collect();
            params.join("&")
        }
        RequestBody::None => String::new(),
    };

    // 计算 请求体body的x-acs-content-sha256 ；准备x-acs-date； x-acs-signature-nonce；待签名请求头
    let hashed_request_payload = if body_content.is_empty() {
        sha256_hex("")
    } else {
        sha256_hex(&body_content)
    };
    // x-acs-date
    let now_time =
        current_timestamp().map_err(|e| format!("Get current timestamp failed: {}", e))?;
    // jiff instead of a second date crate (M6): `Timestamp` is UTC, so the
    // strftime render matches the ACS `x-acs-date` format exactly.
    let datetime = jiff::Timestamp::from_second(now_time as i64)
        .map_err(|e| format!("Get datetime from timestamp failed: {}", e))?;
    let datetime_str = datetime.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    // x-acs-signature-nonce
    let signature_nonce = generate_nonce();
    // println!("Signature Nonce: {}", signature_nonce);
    // 待签名请求头
    let sign_header_arr = &[
        "host",
        "x-acs-action",
        "x-acs-content-sha256",
        "x-acs-date",
        "x-acs-signature-nonce",
        "x-acs-version",
    ];
    let sign_headers = sign_header_arr.join(";");
    // 1.构造规范化请求头
    let mut headers = HeaderMap::new();
    headers.insert("Host", HeaderValue::from_str(host).unwrap());
    headers.insert("x-acs-action", HeaderValue::from_str(action).unwrap());
    headers.insert("x-acs-version", HeaderValue::from_str(version).unwrap());
    headers.insert("x-acs-date", HeaderValue::from_str(&datetime_str).unwrap());
    headers.insert(
        "x-acs-signature-nonce",
        HeaderValue::from_str(&signature_nonce).unwrap(),
    );
    headers.insert(
        "x-acs-content-sha256",
        HeaderValue::from_str(&hashed_request_payload).unwrap(),
    );
    // 2.构造待签名请求头
    let canonical_query_string = build_sored_encoded_query_string(query_params); // 参数编码拼接处理
    // println!("CanonicalQueryString: {}", canonical_query_string);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query_string,
        sign_header_arr
            .iter()
            .map(|&header| format!("{}:{}", header, headers[header].to_str().unwrap()))
            .collect::<Vec<_>>()
            .join("\n"),
        sign_headers,
        hashed_request_payload
    );
    // println!("Canonical Request: {}", canonical_request);
    // 3.计算待签名请求头的 SHA-256 哈希;
    let result = sha256_hex(&canonical_request);
    // 4.构建待签名字符串
    let string_to_sign = format!("ACS3-HMAC-SHA256\n{}", result);
    // 5.计算签名
    let signature = hmac256(access_key_secret.as_bytes(), &string_to_sign)?;
    let data_sign = hex::encode(&signature);
    let auth_data = format!(
        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={},Signature={}",
        access_key_id, sign_headers, data_sign
    );
    // 6.构建 Authorization
    headers.insert("Authorization", HeaderValue::from_str(&auth_data).unwrap());
    // 构造 url 拼接请求参数
    let url = if !query_params.is_empty() {
        format!(
            "https://{}{}?{}",
            host, canonical_uri, canonical_query_string
        )
    } else {
        format!("https://{}{}", host, canonical_uri)
    };
    // 调用发送请求
    let response = send_request(
        &client,
        method,
        &url,
        headers,
        query_params,
        &body,
        &body_content,
    )
    .await?;

    // 读取响应
    let (_, res) = read_response(response).await?;
    Ok(res)
}

/// 发送请求
async fn send_request(
    client: &Client,
    method: Method,
    url: &str,
    headers: HeaderMap,
    _query_params: &[(&str, &str)], // 接收 query 参数
    body: &RequestBody,             // 用此判断 body 数据类型
    body_content: &str,             // body 不为空时 接收 body 请求参数 FormData/Json/Binary
) -> Result<Response, String> {
    let mut request_builder = client.request(method.clone(), url);
    // 添加请求头 headers
    for (k, v) in headers.iter() {
        request_builder = request_builder.header(k, v.clone());
    }
    // 添加请求体 body
    match body {
        RequestBody::Binary(_) => {
            request_builder = request_builder.header("Content-Type", "application/octet-stream");
            request_builder = request_builder.body(body_content.to_string()); // 移动这里的值
        }
        RequestBody::Json(_) => {
            // 如果body为map，且不为空，转化为Json后存储在 body_content 变量中，设置 application/json; charset=utf-8
            if !body_content.is_empty() {
                request_builder = request_builder.body(body_content.to_string());
                request_builder =
                    request_builder.header("Content-Type", "application/json; charset=utf-8");
            }
        }
        RequestBody::FormData(_) => {
            // 处理 form-data 类型，设置 content-type
            if !body_content.is_empty() {
                request_builder =
                    request_builder.header("Content-Type", "application/x-www-form-urlencoded");
                request_builder = request_builder.body(body_content.to_string());
            }
        }
        RequestBody::None => {
            request_builder = request_builder.body(String::new());
        }
    }
    // 构建请求
    let request = request_builder
        .build()
        .map_err(|e| format!("build request fail: {}", e))?;
    // 发起请求
    let response = client
        .execute(request)
        .await
        .map_err(|e| format!("execute request fail: {}", e))?;
    // 返回结果
    Ok(response)
}

/**
 *
 * 签名示例，您需要根据实际情况替换main方法中的示例参数。
 * <p>
 * 通过API元数据获取请求方法（methods）、请求参数名称（name）、请求参数类型（type）、请求参数位置（in）。
 * 1. 请求参数在元数据中显示"in":"query"，通过query_params传参。注：RPC接口该类型参数也支持通过body传参，content-type为application/x-www-form-urlencoded，参见示例三。
 * 2. 请求参数在元数据中显示"in": "body"，通过body传参，MIME类型为application/octet-stream、application/json。RPC接口不建议使用application/json，可使用示例三替代。
 * 2. 请求参数在元数据中显示"in": "formData"，通过body传参，，MIME类型为application/x-www-form-urlencoded。
*/
#[derive(Serialize, Deserialize)]
pub struct OTPCode {
    code: String,
}

#[derive(Serialize, Deserialize)]
pub struct AliResponse {
    #[serde(rename = "Message")]
    message: String,
    #[serde(rename = "RequestId")]
    requestid: String,
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "BizId")]
    bizid: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub async fn send_otp(
    key: &str,
    secret: &str,
    endpoint: &str,
    region: &str,
    mobile: &str,
    otp: &str,
    sign_name: &str,
    template: &str,
) -> Result<String> {
    // H6: bounded-timeout client — a hung SMS peer must not pin the OTP
    // request handler indefinitely. Built inline (not via crate::utils)
    // because this file is also compiled into the standalone `aliapi`
    // binary through #[path], where the crate root has no `utils`.
    let client = Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| Client::new());
    // env::var()表示通过环境变量获取Access Key ID和Access Key Secret
    let access_key_id = key;
    let access_key_secret = secret;

    let access_key_id: &str = access_key_id;
    let access_key_secret: &str = access_key_secret;

    // RPC接口请求示例一：请求参数"in":"query" POST
    let method = Method::POST; // 请求方法
    let host = endpoint; // endpoint
    let canonical_uri = "/"; // RPC接口无资源路径，故使用正斜杠（/）作为CanonicalURI
    let action = "SendSms"; // API名称
    let version = "2017-05-25"; // API版本号
    let region_id = region;
    let mut query: Vec<(&str, &str)> = vec![
        ("RegionId", region_id),
        ("PhoneNumbers", mobile),
        ("SignName", sign_name),
        ("TemplateCode", template),
    ];
    let otp_code = OTPCode {
        code: otp.to_string(),
    };
    let code_str = serde_json::to_string(&otp_code)?;
    query.push(("TemplateParam", code_str.as_str()));
    let query_params: &[(&str, &str)] = &query;
    let body = RequestBody::None;

    // 发起请求
    let result = call_api(
        client.clone(),
        method,        // API请求方式 POST/GET/DELETE
        host,          // API服务地址
        canonical_uri, // API资源路径
        query_params,  // "in":"query" 查询参数
        action,        // API名称
        version,       // API版本号
        body,          // "in":"body" 请求体参数 支持Json/FormData/Binary类型
        access_key_id,
        access_key_secret,
    )
    .await
    .map_err(|e| anyhow::anyhow!("{}", e));
    match result {
        Ok(s) => {
            if let Ok(r) = serde_json::from_str::<AliResponse>(s.as_str()) {
                if r.code == "OK" {
                    Ok(s)
                } else {
                    Err(anyhow::anyhow!("{}", s))
                }
            } else {
                Err(anyhow::anyhow!("{}", s))
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(test, janux_internal_tests))]
mod tests {
    /// M6: the chrono→jiff migration must not change the `x-acs-date`
    /// wire format — ACS expects UTC `YYYY-MM-DDTHH:MM:SSZ` exactly.
    #[test]
    fn acs_date_format_matches_chrono_rendering() {
        let ts = jiff::Timestamp::from_second(1_700_000_000).expect("valid second");
        assert_eq!(
            ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2023-11-14T22:13:20Z"
        );
        let epoch = jiff::Timestamp::from_second(0).expect("epoch");
        assert_eq!(
            epoch.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "1970-01-01T00:00:00Z"
        );
        // Out-of-range seconds must error, not panic (the handler maps the
        // error to the same failure string the chrono path produced).
        assert!(jiff::Timestamp::from_second(i64::MIN).is_err());
    }
}
