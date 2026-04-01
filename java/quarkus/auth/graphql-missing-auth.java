// === Vulnerable cases ===

// 1. @Query without auth
@GraphQLApi
class VulnQueryNoAuth {
    // ruleid: graphql-missing-auth
    @Query
    public Object getUsers() {
        return null;
    }
}

// 2. @Mutation without auth
@GraphQLApi
class VulnMutationNoAuth {
    // ruleid: graphql-missing-auth
    @Mutation
    public Object createUser(Object input) {
        return null;
    }
}

// 3. @Subscription without auth
@GraphQLApi
class VulnSubscriptionNoAuth {
    // ruleid: graphql-missing-auth
    @Subscription
    public Object onUserCreated() {
        return null;
    }
}

// === Safe cases ===

// 4. @Query with @RolesAllowed
@GraphQLApi
class SafeQueryRolesAllowed {
    // ok: graphql-missing-auth
    @Query
    @RolesAllowed("admin")
    public Object getUsers() {
        return null;
    }
}

// 5. @Mutation inside class with @Authenticated
@GraphQLApi
@Authenticated
class SafeMutationClassAuth {
    // ok: graphql-missing-auth
    @Mutation
    public Object createUser(Object input) {
        return null;
    }
}

// 6. Non-GraphQL method
@GraphQLApi
class SafeNoGraphqlAnnotation {
    // ok: graphql-missing-auth
    public Object helper() {
        return null;
    }
}
