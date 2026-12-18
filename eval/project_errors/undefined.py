def total_price(items):
    return sum(item.price for item in items) + shipping_cost


def greet(user):
    return "Hello, " + username


def area(radius):
    return PI * radius * radius


def show():
    print(message)
