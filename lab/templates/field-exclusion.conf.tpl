# Inactive until a real legitimate field false positive is reviewed and qualified.
SecRule REQUEST_METHOD "@streq {{method}}" \
    "id:{{rule_id}},phase:1,pass,log,auditlog,t:none,msg:'Course scoped single field exclusion',chain"
    SecRule REQUEST_URI_RAW "@streq {{raw_path}}" \
        "t:none,chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json(?:[ \t]*;[ \t]*charset=utf-8)?$" \
            "t:none,ctl:ruleRemoveTargetById={{target_rule}};{{target_variable}}"
