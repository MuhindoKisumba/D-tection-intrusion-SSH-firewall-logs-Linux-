/* =========================================================
    DÉTECTION INTRUSION (SSH + FIREWALL + LINUX LOGS)
   - Centralisation des logs
   - Détection brute force SSH
   - Détection IP suspectes
   - Détection scans / firewall
   - Alertes + SIEM JSON + temps réel
   ========================================================= */


/* =========================================================
   1. TABLE LOGS CENTRALISÉS
   ========================================================= */
CREATE TABLE IF NOT EXISTS logs_securite (
    id SERIAL PRIMARY KEY,
    date_log TIMESTAMP,
    source TEXT,              -- ssh / firewall / system
    ip_source TEXT,
    utilisateur TEXT,
    message TEXT,
    raw_log TEXT
);


/* =========================================================
   2. TABLE ALERTES
   ========================================================= */
CREATE TABLE IF NOT EXISTS alertes_intrusion (
    id SERIAL PRIMARY KEY,
    date_alerte TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    type_alerte TEXT,
    gravite TEXT,
    ip_source TEXT,
    message TEXT,
    data JSONB
);


/* =========================================================
   3. FONCTION LOG + SIEM
   ========================================================= */
CREATE OR REPLACE FUNCTION log_intrusion(
    p_type TEXT,
    p_gravite TEXT,
    p_ip TEXT,
    p_message TEXT,
    p_data JSONB
) RETURNS VOID AS $$
BEGIN
    INSERT INTO alertes_intrusion(type_alerte, gravite, ip_source, message, data)
    VALUES (p_type, p_gravite, p_ip, p_message, p_data);

    -- Log PostgreSQL
    RAISE LOG 'INTRUSION [%] [%] IP=% : %', p_type, p_gravite, p_ip, p_message;

    -- Notification temps réel
    PERFORM pg_notify(
        'canal_intrusion',
        json_build_object(
            'type', p_type,
            'gravite', p_gravite,
            'ip', p_ip,
            'message', p_message,
            'data', p_data
        )::text
    );
END;
$$ LANGUAGE plpgsql;


/* =========================================================
   4. DÉTECTION BRUTE FORCE SSH
   ========================================================= */
CREATE OR REPLACE FUNCTION detect_bruteforce()
RETURNS VOID AS $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT ip_source, COUNT(*) AS tentatives
        FROM logs_securite
        WHERE source = 'ssh'
          AND message ILIKE '%failed%'
          AND date_log > NOW() - INTERVAL '5 minutes'
        GROUP BY ip_source
        HAVING COUNT(*) > 5
    LOOP
        PERFORM log_intrusion(
            'BRUTE_FORCE_SSH',
            'CRITIQUE',
            rec.ip_source,
            'Tentatives SSH multiples détectées',
            jsonb_build_object(
                'tentatives', rec.tentatives
            )
        );
    END LOOP;
END;
$$ LANGUAGE plpgsql;


/* =========================================================
   5. DÉTECTION IP SUSPECTE (PAYS / EXTERNE)
   ========================================================= */
CREATE OR REPLACE FUNCTION detect_ip_suspecte()
RETURNS VOID AS $$
BEGIN
    INSERT INTO alertes_intrusion(type_alerte, gravite, ip_source, message, data)
    SELECT 
        'IP_SUSPECTE',
        'WARNING',
        ip_source,
        'Connexion depuis IP inconnue',
        jsonb_build_object('ip', ip_source)
    FROM logs_securite
    WHERE ip_source NOT LIKE '192.168.%'
      AND ip_source NOT LIKE '10.%'
      AND ip_source NOT LIKE '172.%'
      AND date_log > NOW() - INTERVAL '10 minutes';
END;
$$ LANGUAGE plpgsql;


/* =========================================================
   6. DÉTECTION SCAN PORT / FIREWALL
   ========================================================= */
CREATE OR REPLACE FUNCTION detect_scan()
RETURNS VOID AS $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT ip_source, COUNT(*) AS hits
        FROM logs_securite
        WHERE source = 'firewall'
          AND date_log > NOW() - INTERVAL '2 minutes'
        GROUP BY ip_source
        HAVING COUNT(*) > 20
    LOOP
        PERFORM log_intrusion(
            'SCAN_PORT',
            'CRITIQUE',
            rec.ip_source,
            'Scan de ports détecté',
            jsonb_build_object(
                'hits', rec.hits
            )
        );
    END LOOP;
END;
$$ LANGUAGE plpgsql;


/* =========================================================
   7. DÉTECTION COMPTES COMPROMIS
   ========================================================= */
CREATE OR REPLACE FUNCTION detect_compte()
RETURNS VOID AS $$
BEGIN
    INSERT INTO alertes_intrusion(type_alerte, gravite, ip_source, message, data)
    SELECT 
        'COMPTE_SUSPECT',
        'CRITIQUE',
        ip_source,
        'Connexion réussie après échecs multiples',
        jsonb_build_object(
            'user', utilisateur
        )
    FROM logs_securite
    WHERE source = 'ssh'
      AND message ILIKE '%accepted%'
      AND date_log > NOW() - INTERVAL '5 minutes';
END;
$$ LANGUAGE plpgsql;


/* =========================================================
   8. VUE SIEM (FORMAT JSON)
   ========================================================= */
CREATE OR REPLACE VIEW vue_intrusion_siem AS
SELECT 
    id,
    date_alerte,
    type_alerte,
    gravite,
    ip_source,
    message,
    data,
    jsonb_build_object(
        'timestamp', date_alerte,
        'event_type', type_alerte,
        'severity', gravite,
        'ip', ip_source,
        'details', data
    ) AS siem_event
FROM alertes_intrusion;


/* =========================================================
   9. INDEX PERFORMANCE
   ========================================================= */
CREATE INDEX IF NOT EXISTS idx_logs_date ON logs_securite(date_log);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON logs_securite(ip_source);
CREATE INDEX IF NOT EXISTS idx_logs_source ON logs_securite(source);


/* =========================================================
   10. EXÉCUTION MANUELLE (OU CRON)
   ========================================================= */
SELECT detect_bruteforce();
SELECT detect_ip_suspecte();
SELECT detect_scan();
SELECT detect_compte();


/* =========================================================
   11. SIMULATION (TEST)
   ========================================================= */
INSERT INTO logs_securite(date_log, source, ip_source, utilisateur, message)
VALUES 
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password'),
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password'),
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password'),
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password'),
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password'),
(NOW(), 'ssh', '185.100.87.1', 'root', 'Failed password');


/* =========================================================
   12. CONSULTATION ALERTES
   ========================================================= */
SELECT * FROM alertes_intrusion ORDER BY date_alerte DESC;
