# def demo_func(x):
#     x1, x2, x3 = x
#     return x1 ** 2 + (x2 - 0.05) ** 2 + x3 ** 2


# # %% Do PSO
# from sko.PSO import PSO

# pso = PSO(func=demo_func, n_dim=3, pop=40, max_iter=150, lb=[0, -1, 0.5], ub=[1, 1, 1], w=0.8, c1=0.5, c2=0.5)
# pso.run()
# print('best_x is ', pso.gbest_x, 'best_y is', pso.gbest_y)


from sko.PSO import PSO
import numpy as np

def eval_func(P):
    # Here, implement the Fuzzing based on the probability vector P 
    # For example, randomly select a parameter to fuzz based on P 
    # Repeat the Fuzzing for a certain number of times, or until a certain condition is met 
    # Then calculate the ratio of the number of exceptions to the total number of attempts
    return total_exceptions / total_attempts

# Define the dimension of the problem (number of parameters)
d = 10

# Define the bounds of each parameter 
# You can adjust the bounds according to your requirements
max_value = np.ones(d)
min_value = np.zeros(d)
bounds = np.vstack([min_value, max_value]).T 

# Initialize PSO
pso = PSO(func=eval_func, n_dim=d, pop=pop, max_iter=max_iter, lb=min_value, ub=max_value, w=0.8, c1=0.5, c2=0.5)

# Optimization
best_p, best_score = pso.run()


# %% Plot the result
# import matplotlib.pyplot as plt
# plt.switch_backend('agg')

# plt.plot(pso.gbest_y_hist)
# plt.show()
# plt.savefig("./1.jpg")