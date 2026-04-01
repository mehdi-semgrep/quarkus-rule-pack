package interfile.jpql.safe;

import javax.enterprise.context.ApplicationScoped;
import javax.persistence.EntityManager;
import javax.inject.Inject;

@ApplicationScoped
public class SafeUserDao {

    @Inject
    EntityManager em;

    // Safe: uses parameterized query — literal first arg
    public Object searchUsers(String name) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = :name")
                 .setParameter("name", name)
                 .getResultList();
    }
}
