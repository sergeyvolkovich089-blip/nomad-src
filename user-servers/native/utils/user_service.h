#ifndef NOMAD_USER_SERVICE_H
#define NOMAD_USER_SERVICE_H

#include <nomad/nm.h>
#include <nomad/proto/users.h>

int users_open(struct nm_session *session);
const char *users_status(int64_t status);
const char *users_state(const struct nm_users_user_info *info);
void users_field_text(char *out, size_t cap, const uint8_t *field, size_t len);
void users_wipe(void *data, size_t len);
/* The service bits as words ("fs net timer"); parse keeps the other
 * bits of *rights and refuses an unknown word or an empty list. */
void users_rights_text(char *out, size_t cap, uint32_t rights);
bool users_rights_parse(const char *text, uint32_t *rights);
/* Subscribes to the store's events: an owned channel that gets a word
 * per change (nm_drain), or -1. */
int64_t users_watch(struct nm_session *session);
int64_t users_next(struct nm_session *session, uint64_t *cursor, struct nm_users_user_info *info);
int64_t users_get_settings(struct nm_session *session, struct nm_users_settings *settings);
int64_t users_set_settings(struct nm_session *session, struct nm_users_settings *settings);
int64_t users_change(struct nm_session *session, uint64_t op, uint64_t uid, uint64_t fields,
                     struct nm_users_user_edit *edit, uint64_t *created);

#define USERS_LOG_PAGE (4096 / NM_USERS_LOG_RECORD_LEN)
const char *users_event(uint32_t kind);
/* Where a session was opened ("console", "pid 7"), and who acted
 * ("uid 1000", "-" when nobody proved who they are). */
void users_origin_text(char *out, size_t cap, uint32_t pid);
void users_actor_text(char *out, size_t cap, uint32_t actor);
int64_t users_session_next(struct nm_session *s, uint64_t *cursor, struct nm_users_session_info *info);
int64_t users_log_page(struct nm_session *s, uint64_t *cursor, const struct nm_users_user_edit *proof,
                       struct nm_users_log_record records[USERS_LOG_PAGE], size_t *count);
#endif
