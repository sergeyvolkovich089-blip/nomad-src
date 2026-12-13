#ifndef NOMAD_USER_SERVICE_H
#define NOMAD_USER_SERVICE_H

#include <nomad/nm.h>
#include <nomad/proto/users.h>

int users_open(struct nm_session *session);
const char *users_status(int64_t status);
const char *users_state(const struct nm_users_user_info *info);
void users_field_text(char *out, size_t cap, const uint8_t *field, size_t len);
void users_wipe(void *data, size_t len);
int64_t users_next(struct nm_session *session, uint64_t *cursor, struct nm_users_user_info *info);
int64_t users_get_settings(struct nm_session *session, struct nm_users_settings *settings);
int64_t users_set_settings(struct nm_session *session, struct nm_users_settings *settings);
int64_t users_change(struct nm_session *session, uint64_t op, uint64_t uid, uint64_t fields,
                     struct nm_users_user_edit *edit, uint64_t *created);

#endif
