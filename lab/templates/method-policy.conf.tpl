# Generated only from the reviewed business contract and attributed normal cases.
SecRule REQUEST_METHOD "@streq {{method}}" \
    "id:{{rule_id}},phase:1,pass,log,auditlog,t:none,msg:'Course scoped method policy',chain"
    SecRule REQUEST_URI_RAW "@streq {{raw_path}}" \
        "t:none,chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json(?:[ \t]*;[ \t]*charset=utf-8)?$" \
            "t:none,setvar:'tx.allowed_methods={{approved_method_list}}'"
