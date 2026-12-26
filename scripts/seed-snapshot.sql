-- Dump the built-in seed values of a freshly seeded PurpleSpider database as JSON,
-- keyed by natural key. Input for scripts/gen-seed-i18n.py.

SELECT json_build_object(
 'agents', (SELECT json_agg(json_build_object('k',key,'name',name,'description',description,'wrapup_prompt',wrapup_prompt,'task_timeout_wrapup_prompt',task_timeout_wrapup_prompt) ORDER BY key) FROM agents),
 'agent_prompts', (SELECT json_agg(json_build_object('k',a.key||'#'||p.version,'template_text',p.template_text,'note',p.note) ORDER BY a.key,p.version) FROM agent_prompts p JOIN agents a ON a.id=p.agent_id),
 'agent_prompt_vars', (SELECT json_agg(json_build_object('k',a.key||'#'||v.var_name,'description',v.description,'example',v.example) ORDER BY a.key,v.var_name) FROM agent_prompt_vars v JOIN agents a ON a.id=v.agent_id),
 'tools', (SELECT json_agg(json_build_object('k',key,'description',description,'schema',schema::text) ORDER BY key) FROM tools WHERE system),
 'agent_triggers', (SELECT json_agg(json_build_object('k',agent_key,'interval_message',interval_message,'finding_message',finding_message,'goal_message',goal_message,'task_timeout_message',task_timeout_message,'tool_call_message',tool_call_message,'task_create_message',task_create_message) ORDER BY agent_key) FROM agent_triggers),
 'intercept_rules', (SELECT json_agg(json_build_object('k',match_target||'|'||match_type||'|'||pattern,'name',name,'message',message) ORDER BY match_target,match_type,pattern) FROM intercept_rules),
 'asset_intercept_rules', (SELECT json_agg(json_build_object('k',kind||'|'||pattern,'note',note) ORDER BY kind,pattern) FROM asset_intercept_rules)
);
