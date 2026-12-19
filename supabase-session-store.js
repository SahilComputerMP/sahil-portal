const session = require("express-session");

class SupabaseSessionStore extends session.Store {
  constructor(supabaseAdmin) {
    super();
    this.supabaseAdmin = supabaseAdmin;
  }

  get(sid, callback) {
    this.supabaseAdmin
      .from("portal_sessions")
      .select("sess,expire")
      .eq("sid", sid)
      .maybeSingle()
      .then(({ data, error }) => {
        if (error) return callback(error);

        if (!data) return callback(null, null);

        if (new Date(data.expire).getTime() <= Date.now()) {
          return this.destroy(sid, (deleteError) => {
            if (deleteError) return callback(deleteError);
            callback(null, null);
          });
        }

        callback(null, data.sess);
      })
      .catch(callback);
  }

  set(sid, sess, callback = () => {}) {
    const expires = sess.cookie && sess.cookie.expires
      ? new Date(sess.cookie.expires)
      : new Date(Date.now() + 24 * 60 * 60 * 1000);

    this.supabaseAdmin
      .from("portal_sessions")
      .upsert({
        sid,
        sess,
        expire: expires.toISOString()
      }, { onConflict: "sid" })
      .then(({ error }) => callback(error || null))
      .catch(callback);
  }

  touch(sid, sess, callback = () => {}) {
    const expires = sess.cookie && sess.cookie.expires
      ? new Date(sess.cookie.expires)
      : new Date(Date.now() + 24 * 60 * 60 * 1000);

    this.supabaseAdmin
      .from("portal_sessions")
      .update({ expire: expires.toISOString() })
      .eq("sid", sid)
      .then(({ error }) => callback(error || null))
      .catch(callback);
  }

  destroy(sid, callback = () => {}) {
    this.supabaseAdmin
      .from("portal_sessions")
      .delete()
      .eq("sid", sid)
      .then(({ error }) => callback(error || null))
      .catch(callback);
  }
}

module.exports = SupabaseSessionStore;
