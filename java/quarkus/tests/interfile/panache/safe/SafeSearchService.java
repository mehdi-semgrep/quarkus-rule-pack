package interfile.panache.safe;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SafeSearchService {

    // Safe: uses parameterized query — first arg is literal string
    public Object findByName(String name) {
        return Person.find("name = ?1", name);
    }

    // Safe: receives already-sanitized long value
    public Object findById(long id) {
        return Person.find("id = " + id);
    }
}
