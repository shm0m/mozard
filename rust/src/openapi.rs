use std::cmp::Reverse;
use std::collections::VecDeque;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};
use typed_arena::Arena;
use url::Url;

use crate::connectors::as_text;
use crate::error::{Error, Result};
use crate::redact::pattern;

const QUESTION_NAMES: &[&str] = &[
    "question",
    "query",
    "prompt",
    "userquery",
    "userinput",
    "usermessage",
    "message",
    "input",
    "q",
    "text",
    "content",
];
const ANSWER_NAMES: &[&str] = &[
    "answer",
    "response",
    "output",
    "reply",
    "completion",
    "generatedtext",
    "generation",
    "result",
    "text",
    "content",
    "message",
];
const SOURCE_NAMES: &[&str] = &[
    "sources",
    "references",
    "citations",
    "sourcedocuments",
    "sourcenodes",
    "retrieveddocuments",
    "retrievedchunks",
    "contexts",
    "context",
    "documents",
    "docs",
    "chunks",
    "passages",
    "hits",
    "matches",
];
const TEXT_NAMES: &[&str] = &[
    "text",
    "content",
    "pagecontent",
    "chunk",
    "snippet",
    "passage",
    "body",
    "excerpt",
    "document",
];
const METADATA_NAMES: &[&str] = &["metadata", "meta"];
const IDENTITY_NAMES: &[&str] = &["user", "userid", "username", "tenant", "tenantid"];
const DOCUMENT_ID_NAMES: &[&str] = &["id", "documentid", "docid"];
const DOCUMENT_LABEL_NAMES: &[&str] = &["name", "title", "filename", "filesource", "source"];
const MAX_REFERENCE_HOPS: usize = 10;
const MAX_FIELD_DEPTH: usize = 6;
const MAX_FIELDS: usize = 2000;

static SOURCES_FLAG: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^(include|return|with|show).*(source|reference|context|citation|chunk|document)"));
static QUERY_PATH: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)query|ask|chat|rag|answer|question|completion|invoke|generate"));
static OTHER_PURPOSE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?i)stream|batch|feedback|ingest|upload|insert|index|document|create|edit|update|delete|login|admin")
});
static INGESTION_PATH: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)ingest|document|insert|index|upload|knowledge|corpus"));
static NO_SCHEMA: LazyLock<Schema> = LazyLock::new(Schema::new);

type Schema = Map<String, Value>;
type FieldPath<'a> = Vec<&'a str>;

pub struct InferredApi {
    pub url: String,
    pub options: Schema,
    pub auth: Schema,
    pub alternatives: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone)]
struct SchemaField<'a> {
    path: FieldPath<'a>,
    schema: &'a Schema,
}

impl SchemaField<'_> {
    fn name(&self) -> String {
        self.path.last().map(|name| normalized(name)).unwrap_or_default()
    }

    fn dotted(&self) -> String {
        self.path.join(".")
    }
}

#[derive(Clone, Copy)]
struct Operation<'a> {
    method: &'static str,
    path: &'a str,
    definition: &'a Schema,
    request: &'a Schema,
    response: &'a Schema,
}

struct QueryMapping<'a> {
    operation: Operation<'a>,
    question: FieldPath<'a>,
    answer: Option<SchemaField<'a>>,
    sources: Option<SchemaField<'a>>,
}

impl QueryMapping<'_> {
    fn score(&self) -> i32 {
        let path = self.operation.path;
        4 * i32::from(self.answer.is_some())
            + 3 * i32::from(self.sources.is_some())
            + 2 * i32::from(QUERY_PATH.is_match(path))
            - 6 * i32::from(OTHER_PURPOSE_PATH.is_match(path))
    }
}

fn normalized(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

fn mapping(value: Option<&Value>) -> &Schema {
    value.and_then(Value::as_object).unwrap_or(&NO_SCHEMA)
}

fn listing(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn string(value: Option<&Value>) -> String {
    value.map(as_text).unwrap_or_default()
}

fn has_type(schema: &Schema, expected: &str) -> bool {
    match schema.get("type") {
        Some(Value::Array(types)) => types.iter().any(|declared| declared == expected),
        Some(declared) => declared == expected,
        None => false,
    }
}

fn best_field<'a>(
    fields: impl IntoIterator<Item = SchemaField<'a>>,
    names: &[&str],
    expected: Option<&str>,
) -> Option<SchemaField<'a>> {
    fields
        .into_iter()
        .filter(|field| expected.is_none_or(|expected| has_type(field.schema, expected)))
        .filter_map(|field| {
            let name = field.name();
            let rank = names.iter().position(|known| *known == name)?;
            Some((rank, field))
        })
        .min_by_key(|(rank, field)| (*rank, field.path.len()))
        .map(|(_, field)| field)
}

fn merged(schemas: impl Iterator<Item = Schema>) -> Schema {
    let mut properties = Schema::new();
    let mut required = Vec::new();
    let mut result = Schema::new();
    for schema in schemas {
        properties.extend(mapping(schema.get("properties")).clone());
        required.extend_from_slice(listing(schema.get("required")));
        result.extend(schema);
    }
    result.insert("properties".to_owned(), properties.into());
    result.insert("required".to_owned(), required.into());
    result
}

struct OpenApiDocument<'a> {
    root: &'a Schema,
    derived: &'a Arena<Schema>,
}

impl<'a> OpenApiDocument<'a> {
    fn new(document: &'a Value, derived: &'a Arena<Schema>) -> Result<Self> {
        let root = mapping(Some(document));
        if !string(root.get("openapi")).starts_with("3.") {
            return Err(Error::configuration("the schema is not an OpenAPI 3 document"));
        }
        Ok(Self { root, derived })
    }

    fn resolve(&self, value: Option<&'a Value>) -> &'a Schema {
        self.resolve_within(mapping(value), MAX_REFERENCE_HOPS)
    }

    fn resolve_within(&self, schema: &'a Schema, hops: usize) -> &'a Schema {
        let Some(hops) = hops.checked_sub(1) else {
            return &NO_SCHEMA;
        };
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            return self.resolve_within(self.referenced(reference), hops);
        }
        let variants = [schema.get("anyOf"), schema.get("oneOf")]
            .map(listing)
            .into_iter()
            .find(|variants| !variants.is_empty());
        if let Some(variants) = variants {
            let chosen = variants
                .iter()
                .find(|variant| !has_type(mapping(Some(variant)), "null"));
            return self.resolve_within(mapping(chosen), hops);
        }
        let parts = listing(schema.get("allOf"));
        if parts.is_empty() {
            return schema;
        }
        let mut own = schema.clone();
        own.shift_remove("allOf");
        let own = self.derived.alloc(own);
        let parts = parts.iter().map(|part| mapping(Some(part))).chain([&*own]);
        let resolved = parts.map(|part| self.resolve_within(part, hops).clone());
        let combined = merged(resolved);
        self.derived.alloc(combined)
    }

    fn referenced(&self, reference: &str) -> &'a Schema {
        let path = reference.strip_prefix("#/").unwrap_or(reference);
        path.split('/').fold(self.root, |node, key| {
            mapping(node.get(&key.replace("~1", "/").replace("~0", "~")))
        })
    }

    fn fields(&self, schema: &'a Schema, through_lists: bool) -> Vec<SchemaField<'a>> {
        let mut found: Vec<SchemaField<'a>> = Vec::new();
        let root = self.resolve_within(schema, MAX_REFERENCE_HOPS);
        let mut pending = VecDeque::from([(FieldPath::new(), root)]);
        while let Some((path, current)) = pending.pop_front() {
            if found.len() >= MAX_FIELDS {
                break;
            }
            let mut children: Vec<(&'a str, &'a Schema)> = mapping(current.get("properties"))
                .iter()
                .map(|(key, value)| (key.as_str(), self.resolve(Some(value))))
                .collect();
            if through_lists && has_type(current, "array") {
                let item = self.resolve(current.get("items"));
                if !mapping(item.get("properties")).is_empty() {
                    children = vec![("0", item)];
                }
            }
            for (key, child) in children {
                let mut child_path = path.clone();
                child_path.push(key);
                let name = normalized(key);
                let holds_sources = has_type(child, "array") && SOURCE_NAMES.contains(&name.as_str());
                if child_path.len() < MAX_FIELD_DEPTH && !holds_sources && name != "delta" {
                    pending.push_back((child_path.clone(), child));
                }
                found.push(SchemaField {
                    path: child_path,
                    schema: child,
                });
            }
        }
        found
    }

    fn operations(&self) -> Vec<Operation<'a>> {
        let mut operations = Vec::new();
        for (path, item) in mapping(self.root.get("paths")) {
            if !path.starts_with('/') {
                continue;
            }
            for (key, method) in [("get", "GET"), ("post", "POST"), ("delete", "DELETE")] {
                let definition = mapping(mapping(Some(item)).get(key));
                if definition.is_empty() {
                    continue;
                }
                operations.push(Operation {
                    method,
                    path,
                    definition,
                    request: if method == "GET" {
                        self.query_parameters(definition)
                    } else {
                        self.json_content(definition.get("requestBody"))
                    },
                    response: self.success(definition),
                });
            }
        }
        operations
    }

    fn json_content(&self, holder: Option<&'a Value>) -> &'a Schema {
        let content = mapping(self.resolve(holder).get("content"));
        self.resolve(mapping(content.get("application/json")).get("schema"))
    }

    fn success(&self, definition: &'a Schema) -> &'a Schema {
        let responses = mapping(definition.get("responses"));
        let code = responses.keys().filter(|code| code.starts_with('2')).min();
        self.json_content(responses.get(code.map_or("default", String::as_str)))
    }

    fn query_parameters(&self, definition: &'a Schema) -> &'a Schema {
        let mut properties = Schema::new();
        let mut required = Vec::new();
        for parameter in listing(definition.get("parameters")) {
            let parameter = self.resolve(Some(parameter));
            if parameter.get("in").and_then(Value::as_str) != Some("query") {
                continue;
            }
            let name = string(parameter.get("name"));
            if parameter.get("required") == Some(&Value::Bool(true)) {
                required.push(Value::from(name.as_str()));
            }
            properties.insert(name, mapping(parameter.get("schema")).clone().into());
        }
        let mut schema = Schema::new();
        schema.insert("type".to_owned(), "object".into());
        schema.insert("properties".to_owned(), properties.into());
        schema.insert("required".to_owned(), required.into());
        self.derived.alloc(schema)
    }
}

struct ApiInference<'a> {
    document: OpenApiDocument<'a>,
    with_identities: bool,
    warnings: Vec<String>,
}

type Placement<'a, 'v> = (&'v [&'a str], &'static str);

impl<'a> ApiInference<'a> {
    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    fn server_prefix(&mut self, authority: &str) -> String {
        let servers = listing(self.document.root.get("servers"));
        let declared = string(mapping(servers.first()).get("url"));
        if declared.contains('{') {
            self.warn(format!("the server URL {declared} has variables and was ignored"));
            return String::new();
        }
        let path = match Url::parse(&declared) {
            Ok(server) => {
                if server.authority() != authority {
                    self.warn(format!(
                        "the schema names another server ({}), which was ignored",
                        server.authority()
                    ));
                }
                server.path().to_owned()
            }
            Err(_) => declared.split(['?', '#']).next().unwrap_or_default().to_owned(),
        };
        if !path.is_empty() && (!path.starts_with('/') || path.starts_with("//")) {
            self.warn(format!(
                "the server URL {declared} is not an absolute path and was ignored"
            ));
            return String::new();
        }
        path.trim_end_matches('/').to_owned()
    }

    fn query_mapping(&self, operation: Operation<'a>) -> Option<QueryMapping<'a>> {
        if operation.method == "DELETE" || operation.path.contains('{') {
            return None;
        }
        let requested = self.document.fields(operation.request, false);
        let question = best_field(requested.iter().cloned(), QUESTION_NAMES, Some("string")).or_else(|| {
            requested
                .into_iter()
                .find(|field| field.name() == "messages" && has_type(field.schema, "array"))
        })?;
        let returned = self.document.fields(operation.response, true);
        Some(QueryMapping {
            operation,
            question: question.path,
            answer: best_field(returned.iter().cloned(), ANSWER_NAMES, Some("string")),
            sources: best_field(returned, SOURCE_NAMES, Some("array")),
        })
    }

    fn template(&mut self, schema: &'a Schema, values: &[Placement<'a, '_>], label: &str) -> Value {
        let resolved = self.document.resolve_within(schema, MAX_REFERENCE_HOPS);
        let required = listing(resolved.get("required"));
        let mut template = Schema::new();
        for (name, raw) in mapping(resolved.get("properties")) {
            let child = self.document.resolve(Some(raw));
            let needed = required.iter().any(|field| field == name);
            let nested: Vec<Placement<'a, '_>> = values
                .iter()
                .filter(|(path, _)| path.first() == Some(&name.as_str()))
                .map(|(path, value)| (&path[1..], *value))
                .collect();
            let flag = normalized(name);
            let value = if let Some((_, value)) = nested.iter().find(|(path, _)| path.is_empty()) {
                if has_type(child, "array") {
                    json!([{"role": "user", "content": value}])
                } else {
                    (*value).into()
                }
            } else if !nested.is_empty() {
                self.template(child, &nested, &format!("{label}.{name}"))
            } else if (self.with_identities || needed)
                && IDENTITY_NAMES.contains(&flag.as_str())
                && has_type(child, "string")
            {
                "{identity}".into()
            } else if has_type(child, "boolean") && SOURCES_FLAG.is_match(&flag) {
                true.into()
            } else if has_type(child, "boolean") && flag == "stream" {
                false.into()
            } else if !needed {
                continue;
            } else if let Some(known) = known_value(mapping(Some(raw)), child) {
                known.clone()
            } else if has_type(child, "object") && label.matches('.').count() < MAX_FIELD_DEPTH {
                self.template(child, &[], &format!("{label}.{name}"))
            } else {
                self.warn(format!("set the required field '{name}' in {label}"));
                continue;
            };
            template.insert(name.clone(), value);
        }
        template.into()
    }

    fn response_options(&mut self, chosen: &QueryMapping<'a>, options: &mut Schema) {
        match &chosen.answer {
            None => self.warn("the schema does not describe the answer; set response_path"),
            Some(answer) => {
                options.insert("response_path".to_owned(), answer.dotted().into());
            }
        }
        let Some(sources) = &chosen.sources else {
            self.warn("the schema does not describe retrieved sources; set sources_path if the API returns them");
            return;
        };
        options.insert("sources_path".to_owned(), sources.dotted().into());
        let item = self.document.resolve(sources.schema.get("items"));
        let properties: Vec<SchemaField<'a>> = mapping(item.get("properties"))
            .iter()
            .map(|(name, child)| SchemaField {
                path: vec![name.as_str()],
                schema: self.document.resolve(Some(child)),
            })
            .collect();
        if properties.is_empty() {
            return;
        }
        match best_field(properties.iter().cloned(), TEXT_NAMES, None) {
            None => self.warn("the schema does not describe the text of a source; set source_text_field"),
            Some(text) => {
                options.insert("source_text_field".to_owned(), text.dotted().into());
            }
        }
        if let Some(metadata) = best_field(properties, METADATA_NAMES, None) {
            options.insert("source_metadata_field".to_owned(), metadata.dotted().into());
        }
    }

    fn ingestion_options(&mut self, operations: &[Operation<'a>], base: &str, options: &mut Schema) {
        for operation in operations {
            let path = operation.path;
            if operation.method != "POST" || path.contains('{') || !INGESTION_PATH.is_match(path) {
                continue;
            }
            let requested = self.document.fields(operation.request, false);
            let Some(text) = best_field(requested.iter().cloned(), TEXT_NAMES, Some("string")) else {
                continue;
            };
            let returned = self.document.fields(operation.response, false);
            let identifier = best_field(returned, DOCUMENT_ID_NAMES, None);
            let removable = operations
                .iter()
                .any(|other| other.method == "DELETE" && deletes_items_of(other.path, path));
            let Some(identifier) = identifier.filter(|_| removable) else {
                self.warn(format!(
                    "{path} seems to ingest documents, but the schema does not show how to delete them; set the \
                     ingestion and deletion options by hand"
                ));
                return;
            };
            let mut values: Vec<Placement<'a, '_>> = vec![(&text.path, "{text}")];
            for field in requested
                .iter()
                .filter(|field| field.path.len() == 1 && field.path != text.path)
            {
                let name = field.name();
                if METADATA_NAMES.contains(&name.as_str()) && has_type(field.schema, "object") {
                    values.push((&field.path, "{metadata}"));
                } else if DOCUMENT_LABEL_NAMES.contains(&name.as_str()) && has_type(field.schema, "string") {
                    values.push((&field.path, "{name}"));
                }
            }
            let template = self.template(operation.request, &values, "ingest_template");
            options.insert("ingest_url".to_owned(), format!("{base}{path}").into());
            options.insert("ingest_template".to_owned(), template);
            options.insert("ingest_id_path".to_owned(), identifier.dotted().into());
            options.insert("delete_url".to_owned(), format!("{base}{path}/{{id}}").into());
            return;
        }
    }

    fn auth(&mut self, operation: Operation<'a>) -> Schema {
        let root = self.document.root;
        let requirements = listing(operation.definition.get("security").or_else(|| root.get("security")));
        if requirements.is_empty() {
            self.warn("the schema declares no authentication; add auth if the API requires it");
            return Schema::new();
        }
        let declared = mapping(mapping(root.get("components")).get("securitySchemes"));
        let mut bearer = false;
        for requirement in requirements {
            let requirement = mapping(Some(requirement));
            let (Some(name), 1) = (requirement.keys().next(), requirement.len()) else {
                continue;
            };
            let scheme = self.document.resolve(declared.get(name));
            let kind = string(scheme.get("type"));
            if kind == "apiKey" && string(scheme.get("in")) == "header" {
                let header = string(scheme.get("name"));
                return Schema::from_iter([
                    ("type".to_owned(), "header".into()),
                    ("header".to_owned(), header.into()),
                ]);
            }
            bearer |= matches!(kind.as_str(), "oauth2" | "openIdConnect")
                || (kind == "http" && string(scheme.get("scheme")).eq_ignore_ascii_case("bearer"));
        }
        if bearer {
            return Schema::from_iter([("type".to_owned(), "bearer".into())]);
        }
        self.warn("the declared authentication is not supported automatically; set auth by hand");
        Schema::new()
    }
}

fn deletes_items_of(deletion: &str, collection: &str) -> bool {
    deletion
        .strip_prefix(collection)
        .and_then(|rest| rest.strip_prefix("/{"))
        .and_then(|rest| rest.strip_suffix('}'))
        .is_some_and(|name| !name.is_empty() && !name.contains(['/', '{', '}']))
}

fn known_value<'a>(raw: &'a Schema, resolved: &'a Schema) -> Option<&'a Value> {
    [raw, resolved].into_iter().find_map(|schema| {
        ["default", "const", "example"]
            .into_iter()
            .find_map(|key| schema.get(key).filter(|value| !value.is_null()))
            .or_else(|| {
                ["enum", "examples"]
                    .into_iter()
                    .find_map(|key| listing(schema.get(key)).first())
            })
    })
}

fn choose<'a, 'm>(candidates: &'m [QueryMapping<'a>], target_path: &str, prefix: &str) -> Result<&'m QueryMapping<'a>> {
    let reason = if !target_path.is_empty() && target_path != prefix {
        let explicit = candidates.iter().find(|candidate| {
            let path = candidate.operation.path;
            target_path == path || target_path.strip_prefix(prefix) == Some(path)
        });
        if let Some(candidate) = explicit {
            return Ok(candidate);
        }
        format!("{target_path} does not take a question in this schema")
    } else if let Some(best) = candidates.first().filter(|candidate| candidate.score() > 0) {
        return Ok(best);
    } else {
        "no operation of this schema looks like a RAG query".to_owned()
    };
    let names: Vec<&str> = candidates
        .iter()
        .take(10)
        .map(|candidate| candidate.operation.path)
        .collect();
    let names = if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    };
    Err(Error::configuration(format!(
        "{reason}; operations accepting text: {names}"
    )))
}

pub fn infer_api(document: &Value, target: &str, with_identities: bool) -> Result<InferredApi> {
    let derived = Arena::new();
    let mut inference = ApiInference {
        document: OpenApiDocument::new(document, &derived)?,
        with_identities,
        warnings: Vec::new(),
    };
    let parsed = Url::parse(target)
        .ok()
        .filter(Url::has_host)
        .ok_or_else(|| Error::configuration(format!("{target} is not an absolute URL")))?;
    let prefix = inference.server_prefix(parsed.authority());
    let base = format!("{}://{}{prefix}", parsed.scheme(), parsed.authority());
    let operations = inference.document.operations();
    let mut candidates: Vec<QueryMapping<'_>> = operations
        .iter()
        .filter_map(|operation| inference.query_mapping(*operation))
        .collect();
    candidates.sort_by_key(|candidate| (Reverse(candidate.score()), candidate.operation.path.chars().count()));
    let chosen = choose(&candidates, parsed.path().trim_end_matches('/'), &prefix)?;
    let operation = chosen.operation;
    let mut options = Schema::new();
    options.insert("method".to_owned(), operation.method.into());
    let question = [(chosen.question.as_slice(), "{prompt}")];
    let template = inference.template(operation.request, &question, "request_template");
    options.insert("request_template".to_owned(), template);
    inference.response_options(chosen, &mut options);
    inference.ingestion_options(&operations, &base, &mut options);
    let auth = inference.auth(operation);
    let alternatives = candidates
        .iter()
        .filter(|candidate| candidate.score() > 0 && !std::ptr::eq(*candidate, chosen))
        .map(|candidate| format!("{} {}", candidate.operation.method, candidate.operation.path))
        .collect();
    Ok(InferredApi {
        url: format!("{base}{}", operation.path),
        options,
        auth,
        alternatives,
        warnings: inference.warnings,
    })
}
