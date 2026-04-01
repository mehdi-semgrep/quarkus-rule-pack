package interfile.jpql.vuln;

import javax.enterprise.context.ApplicationScoped;
import javax.persistence.EntityManager;
import javax.inject.Inject;

@ApplicationScoped
public class UserDao {

    @Inject
    EntityManager em;

    // Sink: tainted name concatenated into JPQL
    public Object searchUsers(String name) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'");
    }

    // Sink: receives already-tainted query string from controller
    public Object runNativeQuery(String query) {
        return em.createNativeQuery(query);
    }
}
