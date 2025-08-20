package queries

type Queries struct {
	Register      string
	RetrieveUser  string
	LoginLog      string
	GetLoginInfo  string
	GetSusInfo    string
	DetectSus1    string //suspicious login rule no 1; more than 3 failed attempt in 10 minutes:
	DetectSus2    string //suspicious login rule 2: login success from two diff country within a hour
	SuspiciousLog string
	IsSuspicious  string
	ExportCSV     string
}

var Query = Queries{
	Register:     "INSERT INTO users(username, password) VALUES($1, $2)",
	RetrieveUser: "SELECT id,role,password FROM users WHERE username = $1",
	LoginLog:     "INSERT INTO login_events (user_id, ip_address, country, status)VALUES ($1, $2, $3, $4) returning id",

	GetLoginInfo: `SELECT le.timestamp, le.user_id, u.username, le.ip_address, le.country, le.status
            FROM login_events le
            LEFT JOIN users u ON le.user_id = u.id
            ORDER BY le.timestamp DESC
            LIMIT $1`,

	DetectSus1: `SELECT COUNT(*) AS event_count 
							 		FROM login_events 
									WHERE user_id = $1 AND STATUS ='FAIL' AND timestamp >= NOW()- Interval '10 minutes' 
									GROUP BY user_id,status 
								`,

	DetectSus2: `SELECT COUNT(DISTINCT country) AS country_count
FROM login_events
WHERE user_id = $1
  AND status = 'SUCCESS'
  AND timestamp >= NOW() - INTERVAL '1 hour';`,

	SuspiciousLog: `INSERT INTO suspicious_events (rule_type, login_event_id)
        VALUES ($1, $2)`,

	IsSuspicious: `SELECT 1
                FROM suspicious_events se
                JOIN login_events le
                ON se.login_event_id = le.id
                WHERE le.user_id = $1
                LIMIT 1;
`,
	GetSusInfo: `SELECT 
    le.timestamp, 
    le.user_id, 
    u.username, 
    le.ip_address, 
    le.country, 
    le.status,
    se.rule_type,
    se.login_event_id
FROM login_events le
JOIN suspicious_events se ON se.login_event_id = le.id
LEFT JOIN users u ON le.user_id = u.id
ORDER BY le.timestamp DESC
LIMIT $1;`,

	ExportCSV: "COPY suspicious_events TO STDOUT DELIMITER ',' CSV HEADER",
}
