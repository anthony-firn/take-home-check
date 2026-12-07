const query = `
  SELECT
    generateUUIDv4()                                                              AS trace_id,
    now()                                                                         AS ts
  FROM events
`;
module.exports = query;
