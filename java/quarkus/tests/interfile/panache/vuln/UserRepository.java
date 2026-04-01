package interfile.panache.vuln;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class UserRepository {

    // 3-hop sink: receives tainted data via Controller -> Service -> here
    public Object search(String filter) {
        return Person.list("status = " + filter);
    }

    // StringBuilder propagation across files
    public Object searchWithBuilder(String prefix, String userInput) {
        StringBuilder hql = new StringBuilder("SELECT u FROM User u WHERE ");
        hql.append(prefix);
        hql.append(" LIKE '");
        hql.append(userInput);
        hql.append("'");
        return Person.find(hql.toString());
    }
}
