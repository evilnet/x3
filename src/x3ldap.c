/* x3ldap.c - LDAP functionality for x3, by Rubin
 * Copyright 2002-2007 x3 Development Team
 *
 * This file is part of x3.
 *
 * x3 is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with srvx; if not, write to the Free Software Foundation,
 * Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA.
 *
 * 
 * INSTRUCTIONS:
 *   * Setup an ldap server. Add inetOrgAnon to the schema (it is in tools/ldap)
 *   * Make sure ldap is enabled at compile time (debian needs libldap2-dev package)
 *   * Enable ldap in x3.conf and set everything
 *   * Initial import: you can use the secret authserv search action add2ldap
 *     to get your users into ldap. /msg authserv search add2ldap account *
 *
 * TODO:
 *   * get queries working in static existance, so i understand how it works
 *   * get ldap enabled in ./configure
 *   * x3.conf settings to enable/configure its use
 *   * generic functions to enable ldap
 *   * nickserv.c work to use said functions.
 */

#include "config.h"
#ifdef WITH_LDAP

#define LDAP_DEPRECATED 1

#include <stdio.h>
#include <stdlib.h>
#include <ldap.h>

#include "base64.h"
#include "conf.h"
#include "global.h"
#include "log.h"
#include "x3ldap.h"
#include "nsident.h"

extern struct nickserv_config nickserv_conf;


LDAP *ld = NULL;
int admin_bind = false;

int ldap_do_init()
{
   struct timeval timeout;

   admin_bind = false; /* a new connection is bound as nobody */
   if(!nickserv_conf.ldap_enable)
     return false;
   /* TODO: check here for all required config options and exit() out if not present */
   //ld = ldap_init(nickserv_conf.ldap_host, nickserv_conf.ldap_port);

   //if(ld == NULL) {
   if(ldap_initialize(&ld, nickserv_conf.ldap_uri)) {
      log_module(MAIN_LOG, LOG_ERROR, "LDAP initilization failed!\n");
      exit(1);
   }
   ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &nickserv_conf.ldap_version);
   /* X3 waits for every answer, so none may take forever: this covers the
    * connect and the bind, the searches give their own timeout. */
   timeout.tv_sec = nickserv_conf.ldap_timeout;
   timeout.tv_usec = 0;
   ldap_set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &timeout);
   ldap_set_option(ld, LDAP_OPT_TIMEOUT, &timeout);
   log_module(MAIN_LOG, LOG_INFO, "Success! ldap_init() was successfull in connecting to %s\n", nickserv_conf.ldap_uri);
   return true;
}


/* Try to auth someone. If theres problems, try reconnecting 
 * once every 10 seconds for 1 minute.
 * TODO: move this stuff to config file
 */
unsigned int ldap_do_bind( const char *dn, const char *pass)
{
   int q;

   int n = 0;
   while(1) {
      q = ldap_simple_bind_s(ld, dn, pass);
      if(q == LDAP_SUCCESS) {
           log_module(MAIN_LOG, LOG_DEBUG, "bind() successfull! You are bound as %s", dn);
           /* unbind now */
           return q;
      }
      else if(q == LDAP_INVALID_CREDENTIALS) {
        return q;
      }
      else {
        log_module(MAIN_LOG, LOG_ERROR, "Bind failed: %s/******  (%s)", dn, ldap_err2string(q));
        /* ldap_perror(ld, "ldap"); */
        ldap_do_init();
      }
      if(n++ > 1) {
         /* TODO: return to the user that this is a connection error and not a problem
          * with their password
          */
         log_module(MAIN_LOG, LOG_ERROR, "Failing to reconnect to ldap server. Auth failing.");
         return q;
      }
   }
   log_module(MAIN_LOG, LOG_ERROR, "ldap_do_bind falling off the end. this shouldnt happen");
   return q;
}
int ldap_do_admin_bind()
{
   int rc;
   if(!(nickserv_conf.ldap_admin_dn && *nickserv_conf.ldap_admin_dn && 
      nickserv_conf.ldap_admin_pass && *nickserv_conf.ldap_admin_pass)) {
       log_module(MAIN_LOG, LOG_ERROR, "Tried to admin bind, but no admin credentials configured in config file. ldap_admin_dn/ldap_admin_pass");
       return LDAP_OTHER; /* not configured to do this */
    }
    admin_bind = false;
    rc = ldap_do_bind(nickserv_conf.ldap_admin_dn, nickserv_conf.ldap_admin_pass);
    if(rc == LDAP_SUCCESS)
       admin_bind = true;
    return rc;
}


unsigned int ldap_check_auth( const char *account, const char *pass)
{
   char buff[MAXLEN];

   if(!nickserv_conf.ldap_enable)
     return LDAP_OTHER;

   /* A simple bind with a DN and no password is an unauthenticated bind,
    * which a directory that allows them answers with success: never a
    * password check. */
   if(!pass || !*pass)
     return LDAP_INVALID_CREDENTIALS;

   memset(buff, 0, MAXLEN);
   snprintf(buff, sizeof(buff)-1, nickserv_conf.ldap_dn_fmt /*"uid=%s,ou=Users,dc=afternet,dc=org"*/, account);
   admin_bind = false;
   return ldap_do_bind(buff, pass);

}

/* attrs: NULL requests the default set (all user attributes). Operational
 * attributes such as entryUUID are NOT in that set and must be named
 * explicitly, so callers that want one pass their own list.
 */
int ldap_search_user(const char *account, char **attrs, LDAPMessage **entry)
{

   char filter[MAXLEN+1];
   int rc;
   LDAPMessage *res;

   struct timeval timeout;

   memset(filter, 0, MAXLEN+1);
   snprintf(filter, MAXLEN, "(&%s(%s=%s))", nickserv_conf.ldap_filter, nickserv_conf.ldap_field_account, account);
   /*
    Now we do a search;
    */
   timeout.tv_usec = 0;
   timeout.tv_sec  = nickserv_conf.ldap_timeout;
    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }
   //if( (rc = ldap_search_st(ld, nickserv_conf.ldap_base, LDAP_SCOPE_ONELEVEL, filter, NULL, 0, &timeout, &res)) != LDAP_SUCCESS) {
   if( (rc = ldap_search_st(ld, nickserv_conf.ldap_base, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &timeout, &res)) != LDAP_SUCCESS) {
       log_module(MAIN_LOG, LOG_ERROR, "search failed: %s   %s: %s", nickserv_conf.ldap_base, filter, ldap_err2string(rc));
       return(rc);
   }
   log_module(MAIN_LOG, LOG_DEBUG, "Search successfull!  %s    %s\n", nickserv_conf.ldap_base, filter);
   if(ldap_count_entries(ld, res) != 1) {
      log_module(MAIN_LOG, LOG_DEBUG, "LDAP search got %d entries when looking for %s", ldap_count_entries(ld, res), account);
      return(LDAP_OTHER); /* Search was a success, but user not found.. */
   }
   log_module(MAIN_LOG, LOG_DEBUG, "LDAP search got %d entries", ldap_count_entries(ld, res));
   *entry = ldap_first_entry(ld, res);
   return(rc);
}

/* queries the ldap server for account..
 * if a single account match is found, 
 * email is allocated and set to the email address
 * and returns LDAP_SUCCESS. returns LDAP_OTHER if
 * 0 or 2+ entries are matched, or the proper ldap error
 * code for other errors.
 */ 
int ldap_get_user_info(const char *account, char **email) 
{
    int rc;
    struct berval **value;
    LDAPMessage *entry, *res;
    if(email)
      *email = NULL;
    if( (rc = ldap_search_user(account, NULL, &res)) == LDAP_SUCCESS) {
        entry = ldap_first_entry(ld, res);
        value = ldap_get_values_len(ld, entry, nickserv_conf.ldap_field_email);
        if(!value) {
           return(LDAP_OTHER);
        }
        if(email)
          *email = strdup(value[0]->bv_val);
        log_module(MAIN_LOG, LOG_DEBUG, "%s: %s\n", nickserv_conf.ldap_field_email, value[0]->bv_val);
        ldap_value_free_len(value);
        /*
        value = ldap_get_values(ld, entry, "description");
        log_module(MAIN_LOG, LOG_DEBUG, "Description: %s\n", value[0]);
        value = ldap_get_values(ld, entry, "userPassword");
        log_module(MAIN_LOG, LOG_DEBUG, "pass: %s\n", value ? value[0] : "error");
        */
    }
    return(rc);
}

static time_t parse_ldap_generalized_time(const char *s);

/* Read one attribute of the entry ldap_check_auth() binds as for account:
 * the DN ldap_dn_fmt gives, read with a base-scope search, so that it is the
 * entry whose password was checked and not whichever entry a subtree search
 * on the name finds (there can be more than one).
 *
 * The read uses the connection as it is -- right after ldap_check_auth(),
 * bound as the user, who can normally read their own entry, so no admin DN
 * is needed -- and only if that is refused does it bind as the admin, when
 * one is configured, and try again.
 *
 * Returns LDAP_SUCCESS with *value allocated (see nsident_encode_value()),
 * LDAP_NO_SUCH_ATTRIBUTE if the entry has no such value, or the search's
 * error code. */
static int ldap_read_bound_attr(const char *account, const char *attr, char **value, time_t *created)
{
    char dn[MAXLEN];
    char *attrs[] = { NULL, created ? "createTimestamp" : NULL, NULL };
    struct berval **vals;
    struct timeval timeout;
    LDAPMessage *res = NULL, *entry;
    int rc, tries;

    *value = NULL;
    if (created)
        *created = 0;
    memset(dn, 0, sizeof(dn));
    snprintf(dn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, account); /* as the writes do */
    attrs[0] = (char *) attr; /* operational attributes come only when named */
    timeout.tv_usec = 0;
    timeout.tv_sec  = nickserv_conf.ldap_timeout;
    for (tries = 0; ; tries++) {
        rc = ldap_search_st(ld, dn, LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0, &timeout, &res);
        /* Bound as the admin already, only a lost connection is worth a retry. */
        if (rc == LDAP_SUCCESS || tries || (admin_bind && rc != LDAP_SERVER_DOWN)
            || !(nickserv_conf.ldap_admin_dn && *nickserv_conf.ldap_admin_dn)
            || ldap_do_admin_bind() != LDAP_SUCCESS)
            break;
        if (res) {
            ldap_msgfree(res);
            res = NULL;
        }
    }
    if (rc != LDAP_SUCCESS) {
        if (res)
            ldap_msgfree(res);
        return rc;
    }
    if (!(entry = ldap_first_entry(ld, res))) {
        ldap_msgfree(res);
        return LDAP_NO_SUCH_OBJECT;
    }
    vals = ldap_get_values_len(ld, entry, attr);
    if (vals && vals[0])
        *value = nsident_encode_value((const unsigned char *) vals[0]->bv_val, vals[0]->bv_len);
    if (vals)
        ldap_value_free_len(vals);
    if (created && (vals = ldap_get_values_len(ld, entry, "createTimestamp"))) {
        if (vals[0])
            *created = parse_ldap_generalized_time(vals[0]->bv_val);
        ldap_value_free_len(vals);
    }
    ldap_msgfree(res);
    return *value ? LDAP_SUCCESS : LDAP_NO_SUCH_ATTRIBUTE;
}

/* The directory's immutable identity key (entryUUID, or whatever
 * ldap_field_uuid names -- objectGUID on AD) of the entry account binds as.
 *
 * This is the key that distinguishes "the same account, renamed" from "a
 * different account that happens to have taken the same name": a modrdn
 * preserves it, a delete-and-recreate mints a new one.
 *
 * Returns LDAP_SUCCESS with *uuid allocated, LDAP_NO_SUCH_ATTRIBUTE if the
 * entry carries no such attribute, or the search's error code. */
static int ldap_read_uuid(const char *account, char **uuid, time_t *created)
{
    *uuid = NULL;
    if(!(nickserv_conf.ldap_field_uuid && *nickserv_conf.ldap_field_uuid))
      return LDAP_NO_SUCH_ATTRIBUTE;
    return ldap_read_bound_attr(account, nickserv_conf.ldap_field_uuid, uuid, created);
}

int ldap_get_user_uuid(const char *account, char **uuid)
{
    return ldap_read_uuid(account, uuid, NULL);
}

/* The same key when no login was just checked: read as the admin DN, if there
 * is one, so that what may be read does not depend on which user logged in
 * last.  *created, if given, is when that entry was made: 0 if it does not
 * say. */
int ldap_get_entry_uuid(const char *account, char **uuid, time_t *created)
{
    int rc;

    *uuid = NULL;
    if(!admin_bind && nickserv_conf.ldap_admin_dn && *nickserv_conf.ldap_admin_dn
       && LDAP_SUCCESS != (rc = ldap_do_admin_bind()))
      return rc;
    return ldap_read_uuid(account, uuid, created);
}

/* LDAP_SUCCESS if the entry ldap_dn_fmt names for account exists, read as
 * the admin DN; LDAP_NO_SUCH_OBJECT if not; or the read's error. */
int ldap_entry_exists(const char *account)
{
    char *value = NULL;
    int rc;

    if(!admin_bind && LDAP_SUCCESS != (rc = ldap_do_admin_bind()))
      return rc;
    rc = ldap_read_bound_attr(account, "objectClass", &value, NULL);
    free(value);
    return rc == LDAP_NO_SUCH_ATTRIBUTE ? LDAP_SUCCESS : rc;
}

   /*
   ldap_result();
   ldap_first_entry();
   ldap_first_attribute();
   for(;;) {
      ldap_get_values();
      ldap_next_attribute();
   }

   ldap_parse_result();

   ldap_unbind_ext();
   */
   /* get errors with ldap_err2string(); */


/********* base64 stuff ***********/

unsigned char *pack(const char *str, unsigned int *len)
{
    int nibbleshift = 4;
    int first = 1;
    char *v;
    static unsigned char buf[MAXLEN+1];
    int outputpos = -1;

    memset(buf, 0, MAXLEN+1);
    v = (char *)str;
    while(*v) {
        char n = *(v++);

        if((n >= '0') && (n <= '9')) {
            n -= '0';
        } else if ((n >= 'A') && (n <= 'F')) {
                n -= ('A' - 10);
        } else if ((n >= 'a') && (n <= 'f')) {
                n -= ('a' - 10);
        } else {
                printf("pack type H: illegal hex digit %c", n);
                n = 0;
        }

        if (first--) {
                buf[++outputpos] = 0;
        } else {
                first = 1;
        }

        buf[outputpos] |= (n << nibbleshift);
        nibbleshift = (nibbleshift + 4) & 7;
    }
    *len = outputpos+1;
    return(buf);
}

char **make_object_vals()
{
    unsigned int y;
    static char **object_vals = NULL;

    if(object_vals)
       free(object_vals);

    object_vals = malloc(sizeof( *object_vals ) * (nickserv_conf.ldap_object_classes->used+1));

    for(y = 0; y < nickserv_conf.ldap_object_classes->used; y++) {
        object_vals[y] = nickserv_conf.ldap_object_classes->list[y];
    }
    object_vals[y] = NULL;
    return object_vals;
    /* NOTE: The return value of this is only good until the next call to it. */
}

char *make_password(const char *crypted)
{
       char *base64pass;
       unsigned char *packed;
       unsigned int len;
       char *passbuf;

       packed = pack(crypted, &len);
       base64_encode_alloc((char *)packed, len, &base64pass);
       passbuf = malloc(strlen(base64pass) + 1 + 5);
       strcpy(passbuf, "{MD5}");
       strcat(passbuf, base64pass);
       //log_module(MAIN_LOG, LOG_DEBUG, "Encoded password is: '%s'", passbuf);
       free(base64pass);
       return passbuf;

}

LDAPMod **make_mods_add(const char *account, const char *password, const char *email, int *num_mods_ret)
{
    static char *account_vals[] = { NULL, NULL };
    static char *password_vals[] = { NULL, NULL };
    static char *email_vals[] = { NULL, NULL };
    int num_mods = 2;
    int i;
    int mod = 0;
    /* TODO: take this from nickserv_conf.ldap_add_objects */
    LDAPMod **mods;
    static char **object_vals;

    account_vals[0] = NULL;
    account_vals[1] = NULL;
    password_vals[0] = NULL;
    password_vals[1] = NULL;
    email_vals[0] = NULL;
    email_vals[1] = NULL;
    object_vals = make_object_vals();

    account_vals[0] = (char *) account;
    if (password != NULL) {
      password_vals[0] = (char *) password;
      num_mods++;
    }
    email_vals[0] = (char *) email;

    if(!(nickserv_conf.ldap_field_account && *nickserv_conf.ldap_field_account))
       return 0; /* account required */
    if(!(nickserv_conf.ldap_field_password && *nickserv_conf.ldap_field_password))
       return 0; /* password required */
    if(email && *email && nickserv_conf.ldap_field_email && *nickserv_conf.ldap_field_email)
       num_mods++;

    mods = ( LDAPMod ** ) malloc(( num_mods + 1 ) * sizeof( LDAPMod * ));
    for( i = 0; i < num_mods; i++) {
      mods[i] = (LDAPMod *) malloc(sizeof(LDAPMod));
      memset(mods[i], 0, sizeof(LDAPMod));
    }

    mods[mod]->mod_op = LDAP_MOD_ADD;
    mods[mod]->mod_type = strdup("objectclass");
    mods[mod]->mod_values = object_vals;
    mod++;

    mods[mod]->mod_op = LDAP_MOD_ADD;
    mods[mod]->mod_type = strdup(nickserv_conf.ldap_field_account);
    mods[mod]->mod_values = account_vals;
    mod++;

    if (password != NULL) {
      mods[mod]->mod_op = LDAP_MOD_ADD;
      mods[mod]->mod_type = strdup(nickserv_conf.ldap_field_password);
      mods[mod]->mod_values = password_vals;
      mod++;
    }

    if(nickserv_conf.ldap_field_email && *nickserv_conf.ldap_field_email && email && *email) {
      mods[mod]->mod_op = LDAP_MOD_ADD;
      mods[mod]->mod_type = strdup(nickserv_conf.ldap_field_email);
      mods[mod]->mod_values = email_vals;
      mod++;
    }
    mods[mod] = NULL;
    *num_mods_ret = num_mods;
    return mods;
}

int ldap_do_add(const char *account, const char *crypted, const char *email)
{
    char newdn[MAXLEN];
    LDAPMod **mods;
    int rc, i;
    int num_mods;
    char *passbuf = NULL;
    
    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }

    if (crypted != NULL)
      passbuf = make_password(crypted);
    snprintf(newdn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, account);
    mods = make_mods_add(account, (crypted != NULL ? passbuf : crypted), email, &num_mods);
    if(!mods) {
       log_module(MAIN_LOG, LOG_ERROR, "Error building mods for ldap_add");
       return LDAP_OTHER;
    }
    rc = ldap_add_ext_s(ld, newdn, mods, NULL, NULL);
    if(rc != LDAP_SUCCESS && rc!= LDAP_ALREADY_EXISTS) {
       log_module(MAIN_LOG, LOG_ERROR, "Error adding ldap account: %s -- %s", account, ldap_err2string(rc));
    //   return rc;
    }
    //ldap_unbind_s(ld);
    for(i = 0; i < num_mods; i++) {
       free(mods[i]->mod_type);
       free(mods[i]);
    }
    free(mods);
    if (crypted != NULL)
      free(passbuf);
    return rc;
}

int ldap_delete_account(char *account)
{
    char dn[MAXLEN];
    int rc;

    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }

    memset(dn, 0, MAXLEN);
    snprintf(dn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, account);
    return(ldap_delete_s(ld, dn));
}

int ldap_rename_account(char *oldaccount, char *newaccount)
{
    char dn[MAXLEN], newdn[MAXLEN];
    int rc;

    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }

    memset(dn, 0, MAXLEN);
    memset(newdn, 0, MAXLEN);
    snprintf(dn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, oldaccount);
    strcat(newdn, nickserv_conf.ldap_field_account);
    strcat(newdn, "=");
    strcat(newdn, newaccount);
    rc = ldap_modrdn2_s(ld, dn, newdn, true);
    if(rc != LDAP_SUCCESS) {
       log_module(MAIN_LOG, LOG_ERROR, "Error modifying ldap account: %s -- %s", oldaccount, ldap_err2string(rc));
       //return rc;
    }
    return rc;
    
}

LDAPMod **make_mods_modify(const char *password, const char *email, int *num_mods_ret)
{
    static char *password_vals[] = { NULL, NULL };
    static char *email_vals[] = { NULL, NULL };
    int num_mods = 0;
    int i;
    /* TODO: take this from nickserv_conf.ldap_add_objects */
    LDAPMod **mods;

    password_vals[0] = (char *) password;
    email_vals[0] = (char *) email;

    if(!(nickserv_conf.ldap_field_password && *nickserv_conf.ldap_field_password))
       return 0; /* password required */
    /*
    if(email && *email && nickserv_conf.ldap_field_email && *nickserv_conf.ldap_field_email)
       num_mods++;
    */
    if(password)
       num_mods++;
    if(email)
       num_mods++;

    mods = ( LDAPMod ** ) malloc(( num_mods + 1 ) * sizeof( LDAPMod * ));
    for( i = 0; i < num_mods; i++) {
      mods[i] = (LDAPMod *) malloc(sizeof(LDAPMod));
      memset(mods[i], 0, sizeof(LDAPMod));
    }

    i = 0;
    if(nickserv_conf.ldap_field_password && *nickserv_conf.ldap_field_password && 
       password) {
        mods[i]->mod_op = LDAP_MOD_REPLACE;
        mods[i]->mod_type = strdup(nickserv_conf.ldap_field_password);
        mods[i]->mod_values = password_vals;
        i++;
    }

    if(nickserv_conf.ldap_field_email && *nickserv_conf.ldap_field_email && email) {
        mods[i]->mod_op = LDAP_MOD_REPLACE;
        mods[i]->mod_type = strdup(nickserv_conf.ldap_field_email);
        mods[i]->mod_values = email_vals;
        i++;
    }
    mods[i] = NULL;
    *num_mods_ret = num_mods;
    return mods;
}

/* Save OpServ level to LDAP
 *
 * level    - OpServ level
 *
 * A level of <0 will be treated as 0
 */
int ldap_do_oslevel(const char *account, int level, int oldlevel)
{
  LDAPMod **mods;
  static char *oslevel_vals[] = { NULL, NULL };
  char dn[MAXLEN], temp[MAXLEN];
  int rc;

  if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
    log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
    return rc;
  }

  if (level < 0) {
    level = 0;
  }

  snprintf(temp, MAXLEN-1, "%d", (level ? level : oldlevel));
  oslevel_vals[0] = (char *) temp;

  if(!(nickserv_conf.ldap_field_oslevel && *nickserv_conf.ldap_field_oslevel))
    return 0;

  snprintf(dn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, account);

  mods = ( LDAPMod ** ) malloc(( 2 ) * sizeof( LDAPMod * )); /* and the NULL that ends it */
  mods[0] = (LDAPMod *) malloc(sizeof(LDAPMod));
  memset(mods[0], 0, sizeof(LDAPMod));

  mods[0]->mod_op = (level ? LDAP_MOD_REPLACE : LDAP_MOD_DELETE);
  mods[0]->mod_type = strdup(nickserv_conf.ldap_field_oslevel);
  mods[0]->mod_values = oslevel_vals;
  mods[1] = NULL;

  rc = ldap_modify_s(ld, dn, mods);
  if(rc != LDAP_SUCCESS) {
    log_module(MAIN_LOG, LOG_ERROR, "Error modifying ldap OpServ level: %s -- %s", account, ldap_err2string(rc));
    //return rc;
  }
  free(mods[0]->mod_type);
  free(mods[0]);
  free(mods);

  return rc;
}

/* Save email or password to server
 *
 * password - UNENCRYPTED password. This function encrypts if libs are available
 * email    - email address
 *
 * NULL to make no change
 */
int ldap_do_modify(const char *account, const char *password, const char *email)
{
    char dn[MAXLEN];
    LDAPMod **mods;
    int rc, i;
    int num_mods;
    char *passbuf = NULL;
    
    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }

    if(password) {
       passbuf = make_password(password);
    }
    
    snprintf(dn, MAXLEN-1, nickserv_conf.ldap_dn_fmt, account);
    mods = make_mods_modify(passbuf, email, &num_mods);
    if(!mods) {
       log_module(MAIN_LOG, LOG_ERROR, "Error building mods for ldap_do_modify");
       return LDAP_OTHER;
    }
    rc = ldap_modify_s(ld, dn, mods);
    if(rc != LDAP_SUCCESS) {
       log_module(MAIN_LOG, LOG_ERROR, "Error modifying ldap account: %s -- %s", account, ldap_err2string(rc));
    //   return rc;
    }
    for(i = 0; i < num_mods; i++) {
       free(mods[i]->mod_type);
       free(mods[i]);
    }
    free(mods);
    if(passbuf)
      free(passbuf);
    return rc;
}

LDAPMod **make_mods_group(const char *account, int operation, int *num_mods_ret)
{
    static char *uid_vals[] = { NULL, NULL };
    int num_mods = 1;
    int i;
    /* TODO: take this from nickserv_conf.ldap_add_objects */
    LDAPMod **mods;

    uid_vals[0] = (char *) account;

    if(!(nickserv_conf.ldap_field_group_member && *nickserv_conf.ldap_field_group_member))
       return 0; /* password required */

    mods = ( LDAPMod ** ) malloc(( num_mods + 1 ) * sizeof( LDAPMod * ));
    for( i = 0; i < num_mods; i++) {
      mods[i] = (LDAPMod *) malloc(sizeof(LDAPMod));
      memset(mods[i], 0, sizeof(LDAPMod));
    }

    i = 0;
    mods[i]->mod_op = operation;
    mods[i]->mod_type = strdup(nickserv_conf.ldap_field_group_member);
    mods[i]->mod_values = uid_vals;
    i++;
    mods[i] = NULL;
    *num_mods_ret = num_mods;
    return mods;
}


int ldap_add2group(char *account, const char *group)
{
    LDAPMod **mods;
    int num_mods;
    int rc, i;

    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }
    mods = make_mods_group(account, LDAP_MOD_ADD, &num_mods);
    if(!mods) {
       log_module(MAIN_LOG, LOG_ERROR, "Error building mods for add2group");
       return LDAP_OTHER;
    }
    rc = ldap_modify_s(ld, group, mods);
    if(rc != LDAP_SUCCESS && rc != LDAP_TYPE_OR_VALUE_EXISTS) {
       log_module(MAIN_LOG, LOG_ERROR, "Error adding %s to group %s: %s", account, group, ldap_err2string(rc));
       return rc;
    }
    for(i = 0; i < num_mods; i++) {
       free(mods[i]->mod_type);
       free(mods[i]);
    }
    free(mods);
    return rc;
}

int ldap_delfromgroup(char *account, const char *group)
{
    LDAPMod **mods;
    int num_mods;
    int rc, i;

    if(!admin_bind && LDAP_SUCCESS != ( rc = ldap_do_admin_bind())) {
       log_module(MAIN_LOG, LOG_ERROR, "failed to bind as admin");
       return rc;
    }
    mods = make_mods_group(account, LDAP_MOD_DELETE, &num_mods);
    if(!mods) {
       log_module(MAIN_LOG, LOG_ERROR, "Error building mods for delfromgroup");
       return LDAP_OTHER;
    }
    rc = ldap_modify_s(ld, group, mods);
    if(rc != LDAP_SUCCESS && rc != LDAP_NO_SUCH_ATTRIBUTE) {
       log_module(MAIN_LOG, LOG_ERROR, "Error removing %s from group %s: %s", account, group, ldap_err2string(rc));
       return rc;
    }
    for(i = 0; i < num_mods; i++) {
       free(mods[i]->mod_type);
       free(mods[i]);
    }
    free(mods);
    return rc;
}


void ldap_close()
{
   admin_bind = false;
   ldap_unbind_ext(ld, NULL, NULL);
}

/* queries the ldap server for account..
 * returns LDAP_SUCCESS if a match is found
 * returns LDAP_OTHER if no match is found
 * on error returns the proper ldap error
 */
int ldap_user_exists(const char *account)
{
  int rc;
  LDAPMessage *res;

  rc = ldap_search_user(account, NULL, &res);

  return rc;
}

/*
 * Parse LDAP generalized time format (YYYYMMDDHHMMSSZ) to epoch seconds.
 * Returns 0 on failure.
 */
static time_t
parse_ldap_generalized_time(const char *s)
{
    int y, mo, d, h, mi, sec;
    struct tm tm;

    if (!s || sscanf(s, "%4d%2d%2d%2d%2d%2d", &y, &mo, &d, &h, &mi, &sec) != 6)
        return 0;

    memset(&tm, 0, sizeof(tm));
    tm.tm_year = y - 1900;
    tm.tm_mon  = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min  = mi;
    tm.tm_sec  = sec;
    tm.tm_isdst = 0;

    return timegm(&tm);
}

/* Fetch the LDAP createTimestamp for an account.
 * Returns the epoch timestamp, or 0 on failure.
 * createTimestamp is an LDAP operational attribute in generalized time format.
 */
time_t ldap_get_user_create_time(const char *account)
{
    int rc;
    char filter[MAXLEN+1];
    LDAPMessage *res, *entry;
    struct berval **values;
    struct timeval timeout;
    time_t result = 0;
    char *attrs[] = { "createTimestamp", NULL };

    if (!nickserv_conf.ldap_enable)
        return 0;

    snprintf(filter, MAXLEN, "%s=%s", nickserv_conf.ldap_field_account, account);

    timeout.tv_usec = 0;
    timeout.tv_sec  = nickserv_conf.ldap_timeout;

    if (!admin_bind && LDAP_SUCCESS != (rc = ldap_do_admin_bind())) {
        log_module(MAIN_LOG, LOG_ERROR, "ldap_get_user_create_time: failed to bind as admin");
        return 0;
    }

    rc = ldap_search_st(ld, nickserv_conf.ldap_base, LDAP_SCOPE_ONELEVEL,
                        filter, attrs, 0, &timeout, &res);
    if (rc != LDAP_SUCCESS) {
        log_module(MAIN_LOG, LOG_ERROR, "ldap_get_user_create_time: search failed for %s: %s",
                   account, ldap_err2string(rc));
        return 0;
    }

    if (ldap_count_entries(ld, res) != 1) {
        log_module(MAIN_LOG, LOG_DEBUG, "ldap_get_user_create_time: got %d entries for %s",
                   ldap_count_entries(ld, res), account);
        ldap_msgfree(res);
        return 0;
    }

    entry = ldap_first_entry(ld, res);
    values = ldap_get_values_len(ld, entry, "createTimestamp");
    if (values && values[0]) {
        result = parse_ldap_generalized_time(values[0]->bv_val);
        log_module(MAIN_LOG, LOG_DEBUG, "ldap_get_user_create_time: %s = %s -> %lu",
                   account, values[0]->bv_val, (unsigned long)result);
        ldap_value_free_len(values);
    } else {
        log_module(MAIN_LOG, LOG_DEBUG, "ldap_get_user_create_time: no createTimestamp for %s",
                   account);
    }

    ldap_msgfree(res);
    return result;
}

#endif
