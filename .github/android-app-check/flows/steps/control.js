const reply = http.post(`${CONTROL}/${CALL}`, { body: "{}" });
if (!reply.ok) throw new Error(`${CALL}: ${reply.body}`);
Object.assign(output, JSON.parse(reply.body));
